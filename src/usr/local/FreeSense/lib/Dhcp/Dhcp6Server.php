<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\XmlFields;
use FreeSense\Dns\Forwarder\ForwarderConfig;
use FreeSense\Dns\ResolverSettings;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/**
 * The Kea DHCPv6 configuration of the saved dhcpdv6 interfaces, as pinned services_kea6_configure() (Kea branch). Pure: the caller
 * supplies the live prefix of each interface. Subnet IDs are the record position in dhcpdv6 plus one, so lease registration and
 * prefix routes can name a subnet without the generated file.
 */
final readonly class Dhcp6Server {
	public const string HOOK_SCRIPT = '/usr/local/share/kea/scripts/freesense-lease-event';

	/** @param array<string,Dhcp6Prefix> $prefixes live prefixes by role; an enabled role without one is skipped like the pinned code */
	/** Placeholder for the state directory in the high availability hook; render() substitutes the real one. */
	private const string STATE = '{freesense-kea6-state}';

	/** @param array<string,string> $haFiles TLS files of the high availability hook (name => PEM), written beside the state */
	private function __construct(public array $devices, private array $config, public array $subnets, private ?array $haHook = null,
		public array $haFiles = []) {}

	public static function fromDocument(DOMDocument $doc, array $prefixes): ?self {
		$roles = Dhcp6Settings::enabledRoles($doc);
		if ($roles === [] || ServerRelayExclusion::relayEnabled($doc, 6)) {
			return null;
		}
		$path = new DOMXPath($doc);
		$systemDomain = trim($path->evaluate('string(/freesense/system/domain)'));
		$systemDns = [];
		foreach ($path->query('/freesense/system/dnsserver') as $node) {
			$value = trim($node->textContent);
			if (TextFormat::Ipv6->accepts($value)) {
				$systemDns[] = $value;
			}
		}
		$resolver = false;
		try {
			// The DNS Resolver or the DNS Forwarder answers on the interface address.
			$resolver = ResolverSettings::fromDocument($doc)->enabled || ForwarderConfig::servesLocalhost($doc);
		} catch (InvalidArgumentException) {
			// An unreadable resolver section cannot be offered as the DNS server.
		}
		$global = Dhcp6GlobalSettings::read($doc);
		$subnets = $devices = $known = $summary = $classes = [];
		foreach ($path->query('/freesense/dhcpdv6/*') as $position => $record) {
			if (!$record instanceof DOMElement || !in_array($record->tagName, $roles, true) || !isset($prefixes[$record->tagName])) {
				continue;
			}
			$prefix = $prefixes[$record->tagName];
			$id = $position + 1;
			[$subnet, $duids, $tests] = self::subnet($record, $prefix, $id, $systemDomain, $systemDns, $resolver);
			$subnets[] = $subnet;
			foreach ($tests as $name => $test) {
				$classes[] = ['name' => $name, 'test' => $test];
			}
			$devices[$prefix->device] = true;
			$known += $duids;
			$summary[$id] = ['role' => $record->tagName, 'device' => $prefix->device, 'subnet' => $prefix->network,
				'domain' => $subnet['option-data'][0]['data'] ?? null];
		}
		if ($subnets === []) {
			return null;
		}
		$config = [
			'interfaces-config' => ['interfaces' => array_keys($devices)],
			'valid-lifetime' => 7200, 'max-valid-lifetime' => 86400,
			'host-reservation-identifiers' => ['hw-address', 'duid'],
			'sanity-checks' => ['lease-checks' => 'fix-del'],
			'loggers' => [['name' => 'kea-dhcp6', 'output-options' => [['output' => 'syslog']], 'severity' => $global['logLevel']]],
			'subnet6' => $subnets,
		];
		if ($classes !== []) {
			$config['client-classes'] = $classes;
		}
		if ($known !== []) {
			$config['reservations'] = array_map(static fn(string $duid): array => ['duid' => $duid], array_keys($known));
		}
		$custom = KeaCustomConfig::decode($global['customKeaConfig'], 'customKeaConfig');
		[$haHook, $haFiles] = KeaHighAvailability::hook($doc, self::STATE);
		return new self(array_keys($devices), KeaCustomConfig::merge($config, $custom), $summary, $haHook, $haFiles);
	}

	private static function subnet(DOMElement $record, Dhcp6Prefix $prefix, int $id, string $systemDomain, array $systemDns, bool $resolver): array {
		$values = Dhcp6Fields::read($record, false);
		$subnet = ['id' => $id, 'interface' => $prefix->device, 'subnet' => $prefix->network];
		if ($values['pdPrefix'] !== '') {
			$subnet['pd-pools'] = [['prefix' => inet_ntop(inet_pton($values['pdPrefix'])), 'prefix-len' => $values['pdPrefixLength'],
				'delegated-len' => $values['pdDelegatedLength']]];
		}
		if ($values['defaultLease'] !== null) {
			$subnet['valid-lifetime'] = $values['defaultLease'];
		}
		if ($values['maxLease'] !== null) {
			$subnet['max-valid-lifetime'] = $values['maxLease'];
		}
		$options = [];
		$search = [$values['domain'] !== '' ? $values['domain'] : $systemDomain, ...Dhcp6Fields::searchList($values['domainSearchList'])];
		$search = array_values(array_filter($search, static fn(string $domain): bool => $domain !== ''));
		if ($search !== []) {
			$options[] = ['name' => 'domain-search', 'data' => implode(', ', $search), 'always-send' => true];
		}
		$dns = [];
		if ($values['dnsEnabled']) {
			if ($values['dns'] !== []) {
				$dns = $values['dns'];
			} elseif ($resolver) {
				$dns = [$prefix->address];
			} else {
				foreach ($systemDns as $server) {
					$dns[] = $prefix->tracked && Dhcp6Prefix::acceptsStored($server, true, null) ? $prefix->merge($server) : $server;
				}
			}
		}
		if ($dns !== []) {
			$options[] = ['name' => 'dns-servers', 'data' => implode(', ', $dns)];
		}
		$ntp = self::servers($values['ntp'], $prefix);
		if ($ntp !== []) {
			$options[] = ['name' => 'sntp-servers', 'data' => implode(', ', $ntp)];
		}
		if ($values['netboot'] && $values['bootfileUrl'] !== '') {
			$options[] = ['name' => 'bootfile-url', 'data' => $values['bootfileUrl']];
		}
		if ($options !== []) {
			$subnet['option-data'] = $options;
		}
		$pools = $tests = [];
		$global = false;
		$all = [$values];
		foreach ((new XmlEdit($record))->children('pool') as $pool) {
			$all[] = Dhcp6Fields::read($pool, true);
		}
		foreach ($all as $index => $pool) {
			if ($pool['rangeFrom'] === '') {
				continue;
			}
			$from = $prefix->merge($pool['rangeFrom']);
			$to = $prefix->merge($pool['rangeTo']);
			if (!$prefix->contains($from) || !$prefix->contains($to)) {
				// Pinned: "The specified range lies outside of the current subnet. Skipping DHCP6 entry."
				continue;
			}
			$class = 'pool_' . $record->tagName . '_' . $index;
			$tests[$class] = $pool['denyUnknown'] === 'disabled' ? "member('ALL')" : "member('KNOWN')";
			$global = $global || $pool['denyUnknown'] === 'enabled';
			$entry = ['pool' => "$from - $to", 'client-classes' => [$class]];
			if ($index > 0) {
				$poolOptions = [];
				$poolSearch = array_values(array_filter([$pool['domain'], ...Dhcp6Fields::searchList($pool['domainSearchList'])], static fn(string $d): bool => $d !== ''));
				if ($poolSearch !== []) {
					$poolOptions[] = ['name' => 'domain-search', 'data' => implode(', ', $poolSearch), 'always-send' => true];
				}
				if ($values['dnsEnabled'] && $pool['dns'] !== []) {
					$poolOptions[] = ['name' => 'dns-servers', 'data' => implode(', ', $pool['dns'])];
				}
				$poolNtp = self::servers($pool['ntp'], $prefix);
				if ($poolNtp !== []) {
					$poolOptions[] = ['name' => 'sntp-servers', 'data' => implode(', ', $poolNtp)];
				}
				if ($pool['netboot'] && $pool['bootfileUrl'] !== '') {
					$poolOptions[] = ['name' => 'bootfile-url', 'data' => $pool['bootfileUrl']];
				}
				if ($poolOptions !== []) {
					$entry['option-data'] = $poolOptions;
				}
				$entry = KeaCustomConfig::merge($entry, KeaCustomConfig::decode($pool['customKeaConfig'], 'customKeaConfig'));
			}
			$pools[] = $entry;
		}
		if ($pools !== []) {
			$subnet['pools'] = $pools;
		}
		$reservations = $duids = [];
		foreach ((new XmlEdit($record))->children('staticmap') as $node) {
			$map = Dhcp6StaticMapping::fromXml($node);
			if (Dhcp6StaticMapping::duid($map->duid) === null) {
				continue;
			}
			$entry = ['duid' => $map->duid];
			$duids[$map->duid] = true;
			if ($map->address !== '' && IpLiteral::parse($map->address)?->version() === 6) {
				$entry['ip-addresses'] = [$prefix->merge($map->address)];
			}
			if ($map->pdPrefix !== '' && $values['pdPrefix'] !== '') {
				$entry['prefixes'] = [$map->pdPrefix];
			}
			if ($map->hostname !== '') {
				$entry['hostname'] = str_replace([' ', '.'], '_', $map->hostname);
			}
			$reservations[] = KeaCustomConfig::merge($entry, KeaCustomConfig::decode($map->customKeaConfig, 'customKeaConfig'));
		}
		if ($reservations !== []) {
			$subnet['reservations'] = $reservations;
		}
		if ($global) {
			$subnet['reservations-global'] = true;
		}
		$subnet['reservations-in-subnet'] = true;
		$subnet = KeaCustomConfig::merge($subnet, KeaCustomConfig::decode($values['customKeaConfig'], 'customKeaConfig'));
		return [$subnet, $duids, $tests];
	}

	private static function servers(array $servers, Dhcp6Prefix $prefix): array {
		$result = [];
		foreach ($servers as $server) {
			if (TextFormat::Ipv6->accepts($server)) {
				$result[] = $prefix->tracked && Dhcp6Prefix::acceptsStored($server, true, null) ? $prefix->merge($server) : $server;
			}
		}
		return $result;
	}

	/** The complete Kea document for one private state directory. */
	public function render(string $directory): string {
		if (!preg_match('~\A/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*/)*[A-Za-z0-9_-][A-Za-z0-9._-]*\z~', $directory) || strlen($directory . '/control.sock') > 103) {
			throw new InvalidArgumentException('Choose a short absolute Kea state directory.');
		}
		$config = $this->config + [
			'lease-database' => ['type' => 'memfile', 'persist' => true, 'name' => $directory . '/leases6.csv'],
			'control-sockets' => [['socket-type' => 'unix', 'socket-name' => $directory . '/control.sock']],
			'hooks-libraries' => $this->haHook === null ? self::hooks() : [...self::hooks(), $this->haHook],
		];
		ksort($config);
		$text = json_encode(['Dhcp6' => $config], JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
		return str_replace(self::STATE, $directory, $text);
	}

	/** lease_cmds stores the search domain, client address and interface with each lease; run_script reports lease events. */
	public static function hooks(): array {
		return [
			['library' => 'libdhcp_lease_cmds.so', 'parameters' => ['binding-variables' => [
				['name' => 'domain-search', 'expression' => "split(split(option[24].text, ' ', 3), '\"', 2)", 'source' => 'response'],
				['name' => 'remote-addr', 'expression' => 'addrtotext(pkt.src)', 'source' => 'query'],
				['name' => 'iface-name', 'expression' => 'pkt.iface', 'source' => 'query'],
			]]],
			['library' => 'libdhcp_run_script.so', 'parameters' => ['name' => self::HOOK_SCRIPT, 'sync' => false]],
		];
	}

	public function config(): array {
		return $this->config;
	}
}
