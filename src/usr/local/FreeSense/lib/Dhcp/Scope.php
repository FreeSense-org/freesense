<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use DOMDocument;
use DOMXPath;
use FreeSense\Config\XmlFields;
use FreeSense\Dns\Forwarder\ForwarderConfig;
use FreeSense\Dns\ResolverSettings;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Network\Interfaces\WanAddress;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/** The checked Kea subnet of one served interface. */
final readonly class Scope {
	private function __construct(public string $role, public int $id, public string $device, public string $address, public int $prefix,
		public string $network, public AddressPool $pool, private ?string $gateway, private array $dns, private int $lifetime,
		private int $maximum, public array $reservations, public array $pools = [], public array $options = []) {}

	/** A stable Kea subnet ID, so saved leases keep their interface when others are added: LAN 1, OPTn n+1. */
	public static function id(string $role): int {
		if ($role === 'lan') {
			return 1;
		}
		if (preg_match('/\Aopt([1-9][0-9]{0,8})\z/', $role, $match) !== 1) {
			throw new InvalidArgumentException('The DHCP server is not offered on this interface.');
		}
		return (int)$match[1] + 1;
	}

	/** @param array{device:string,address:string,prefix:string} $facts one entry of ServerInterfaces::offered() */
	public static function compile(DOMDocument $document, ScopeSettings $settings, array $facts): self {
		['device' => $device, 'address' => $address, 'prefix' => $prefix] = $facts;
		$pool = AddressPool::between($settings->from, $settings->to, $address, $prefix);
		$network = LanAddress::network("$address/$prefix");
		$gateway = $settings->gateway ?? (self::routes($document) ? $address : 'none');
		if ($gateway !== 'none') {
			if (!LanAddress::isHostOnNetwork($gateway, $network)) {
				throw new InvalidField('gateway', 'The DHCP router must be a usable address on the interface subnet.');
			}
			$pool->exclude($gateway, 'gateway');
		}
		$dns = self::dnsServers($document, $settings, $address);
		// The primary pool takes its access rules from the interface; each additional pool carries its own options.
		$pools = [[$pool, array_intersect_key($settings->options, ['denyUnknown' => true, 'macAllow' => true, 'macDeny' => true])]];
		foreach ($settings->pools as $row) {
			$extra = AddressPool::between($row['from'], $row['to'], $address, $prefix);
			foreach ($pools as [$other]) {
				if ($extra->overlaps($other->from, $other->to)) {
					throw new InvalidField('from', 'The ranges of two address pools overlap.');
				}
			}
			if ($gateway !== 'none') {
				$extra->exclude($gateway, 'from');
			}
			if (isset($row['gateway']) && $row['gateway'] !== 'none' && !LanAddress::isHostOnNetwork($row['gateway'], $network)) {
				throw new InvalidField('gateway', 'The DHCP router must be a usable address on the interface subnet.');
			}
			$pools[] = [$extra, array_diff_key($row, ['from' => true, 'to' => true, 'description' => true])];
		}
		$reserved = [...StaticMappings::interfaceAddresses($document), $gateway, ...$dns];
		foreach ($pools as [$range]) {
			StaticMappings::checkAddresses($settings->reservations, $network, $reserved, $range);
			foreach ($dns as $server) {
				$range->exclude($server, $settings->dns === [] ? 'to' : 'dns');
			}
		}
		if ($settings->maxLease < $settings->defaultLease) {
			throw new InvalidField('maxLease', 'The maximum lease time must cover the default lease time.');
		}
		return new self($settings->role, self::id($settings->role), $device, $address, (int)$prefix, $network, $pool,
			$gateway === 'none' ? null : $gateway, $dns, $settings->defaultLease, $settings->maxLease, $settings->reservations, $pools, $settings->options);
	}

	/** Whether the firewall routes for its clients: it has a WAN. Its other uplinks are checked by their own owners. */
	private static function routes(DOMDocument $document): bool {
		try {
			return WanAddress::validatedSettings($document) !== null;
		} catch (InvalidArgumentException) {
			return true;
		}
	}

	/** The saved DNS servers, else the resolver on this interface when it listens there, else the System DNS servers (1.2). */
	public static function dnsServers(DOMDocument $doc, ScopeSettings $settings, string $address): array {
		if ($settings->dns !== []) { return $settings->dns; }
		$resolver = ResolverSettings::fromDocument($doc);
		if (($resolver->enabled && $resolver->listensOn($settings->role)) || ForwarderConfig::listensOn($doc, $settings->role)) {
			return [$address];
		}
		$servers = [];
		foreach ((new DOMXPath($doc))->query('/freesense/system/dnsserver') as $field) {
			$value = XmlFields::text($field);
			if (!TextFormat::Ipv6->accepts($value)) {
				ScopeSettings::addDns($servers, $value);
			}
		}
		return $servers;
	}

	/** Whether clients with a static mapping on another interface count as known here. */
	public function knowsEveryInterface(): bool {
		return array_any($this->pools, static fn(array $pool): bool => ($pool[1]['denyUnknown'] ?? '') === 'enabled');
	}

	/**
	 * The Kea `subnet4` entry and the client classes it names.
	 * @return array{0:array,1:list<array>}
	 */
	public function kea(?string $domain): array {
		$options = [];
		if ($this->gateway !== null) {
			$options[] = ['name' => 'routers', 'data' => $this->gateway];
		}
		if ($this->dns !== []) {
			$options[] = ['name' => 'domain-name-servers', 'data' => implode(', ', $this->dns)];
		}
		if (!isset($this->options['domain']) && $domain !== null) {
			$options[] = ['name' => 'domain-name', 'data' => $domain];
		}
		array_push($options, ...ScopeOptions::kea($this->options));
		$classes = $boot = ScopeOptions::bootClasses($this->options, $this->role);
		$pools = [];
		foreach ($this->pools as $index => [$range, $values]) {
			$entry = ['pool' => $range->from . ' - ' . $range->to];
			$test = self::allowTest($values);
			if ($test !== null) {
				$name = "pool_{$this->role}_$index";
				$classes[] = ['name' => $name, 'test' => $test];
				$entry['client-classes'] = [$name];
			}
			if ($index > 0) {
				$data = ScopeOptions::kea($values);
				if ($data !== []) {
					$entry['option-data'] = $data;
				}
				$extra = ScopeOptions::bootClasses($values, "{$this->role}_pool_$index");
				if ($extra !== []) {
					array_push($classes, ...$extra);
					$entry['evaluate-additional-classes'] = array_column($extra, 'name');
				}
				$entry = KeaCustomConfig::merge($entry, KeaCustomConfig::decode($values['customKeaConfig'] ?? '', 'customKeaConfig'));
			}
			$pools[] = $entry;
		}
		$subnet = ['id' => $this->id, 'interface' => $this->device, 'subnet' => $this->network, 'pools' => $pools, 'option-data' => $options,
			'valid-lifetime' => $this->lifetime, 'max-valid-lifetime' => $this->maximum];
		if ($boot !== []) {
			$subnet['evaluate-additional-classes'] = array_column($boot, 'name');
		}
		if (isset($this->options['netboot'], $this->options['nextServer'])) {
			$subnet['next-server'] = $this->options['nextServer'];
		}
		if (isset($this->options['ignoreClientIds'])) {
			$subnet['match-client-id'] = false;
		}
		if ($this->knowsEveryInterface()) {
			$subnet['reservations-global'] = true;
			$subnet['reservations-in-subnet'] = true;
		}
		if ($this->reservations) {
			$subnet['reservations-out-of-pool'] = true;
			$subnet['reservations'] = array_values(array_map(static fn(StaticMapping $row): array => $row->kea(), $this->reservations));
		}
		return [KeaCustomConfig::merge($subnet, KeaCustomConfig::decode($this->options['customKeaConfig'] ?? '', 'customKeaConfig')), $classes];
	}

	/** The pinned pool restriction (MAC Allow, MAC Deny, Deny Unknown Clients); null admits every client. */
	private static function allowTest(array $values): ?string {
		$tests = [];
		$macs = static fn(string $list): string => '(' . implode(' or ', array_map(ScopeOptions::macTest(...), explode(',', $list))) . ')';
		if (isset($values['macAllow'])) {
			$tests[] = $macs($values['macAllow']);
		}
		if (isset($values['macDeny'])) {
			$tests[] = 'not ' . $macs($values['macDeny']);
		}
		if (($values['denyUnknown'] ?? 'disabled') !== 'disabled') {
			$tests[] = "member('KNOWN')";
		}
		return $tests === [] ? null : implode(' and ', $tests);
	}
}
