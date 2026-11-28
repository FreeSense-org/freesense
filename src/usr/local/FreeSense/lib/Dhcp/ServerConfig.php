<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use DOMDocument;
use DOMXPath;
use FreeSense\Config\XmlFields;
use FreeSense\Dns\ResolverSettings;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Network\Interfaces\WanAddress;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/** Kea DHCPv4 configuration for one dynamic pool on the assigned LAN. */
final readonly class ServerConfig {
	// Kea config-get expands all 128 reservations with its native defaults and identifier spelling.
	public const int READBACK_LIMIT = 524288;

	private function __construct(public string $device, public string $address, private string $network,
		private LanPool $pool, private ?string $gateway, private array $dns, private int $lifetime,
		private int $maximum, private array $reservations, private ?string $domain = null) {}

	public static function fromDocument(DOMDocument $document, InterfaceSnapshot $snapshot): ?self {
		$config = self::fromSaved($document);
		if ($config !== null) {
			InterfaceBinding::forRole($document, 'lan')->activeStaticIpv4($snapshot);
			$live = [];
			foreach ($snapshot->devices as $device) {
				foreach ($device['inet'] as $inet) {
					$config->pool->exclude($inet['address']);
					$live[] = $inet['address'];
				}
			}
			StaticMappings::checkAddresses($config->reservations, $config->network, $live, null);
		}
		return $config;
	}

	/** Validate a draft against the saved assignment before persisting a management transaction. */
	public static function fromSaved(DOMDocument $document): ?self {
		$settings = LanSettings::fromDocument($document);
		foreach (\FreeSense\Network\VirtualIp\VirtualIps::choices($document, 'lan', 4) as $vip) {
			$settings->requireFreeAddress($vip['address']);
		}
		if (!$settings->enabled) {
			return null;
		}
		$binding = InterfaceBinding::forRole($document, 'lan');
		[$address, $prefix] = $binding->configuredStaticIpv4();
		$pool = LanPool::between($settings->from, $settings->to, $address, $prefix);
		$network = LanAddress::network("$address/$prefix");
		$gateway = $settings->gateway ?? (WanAddress::validatedSettings($document) === null ? 'none' : $address);
		if ($gateway !== 'none') {
			if (!LanAddress::isHostOnNetwork($gateway, $network)) {
				throw new InvalidField('gateway', 'The DHCP router must be a usable address on the LAN.');
			}
			$pool->exclude($gateway, 'gateway');
		}
		$dns = self::dnsServers($document, $settings, $address);
		StaticMappings::checkAddresses($settings->reservations, $network, [...StaticMappings::interfaceAddresses($document), $gateway, ...$dns], $pool);
		foreach ($dns as $server) {
			$pool->exclude($server, $settings->dns === [] ? 'to' : 'dns');
		}
		if ($settings->maxLease < $settings->defaultLease) {
			throw new InvalidField('maxLease', 'The maximum lease time must cover the default lease time.');
		}
		return new self($binding->device, $address, $network, $pool, $gateway === 'none' ? null : $gateway,
			$dns, $settings->defaultLease, $settings->maxLease, $settings->reservations, self::domainName($document));
	}

	public function render(string $leaseFile): string {
		if (!preg_match('~\A/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*/)+[A-Za-z0-9_-][A-Za-z0-9._-]*\.csv\z~', $leaseFile)
			|| strlen(dirname($leaseFile) . '/control.sock') > 103 || strlen(basename($leaseFile)) > 240) {
			throw new InvalidArgumentException('Choose an absolute lease CSV path in the managed Kea directory.');
		}
		$options = [];
		if ($this->gateway !== null) {
			$options[] = ['name' => 'routers', 'data' => $this->gateway];
		}
		if ($this->dns !== []) {
			$options[] = ['name' => 'domain-name-servers', 'data' => implode(', ', $this->dns)];
		}
		if ($this->domain !== null) {
			$options[] = ['name' => 'domain-name', 'data' => $this->domain];
		}
		$config = [
			'interfaces-config' => ['interfaces' => [$this->device], 'dhcp-socket-type' => 'raw'],
			'hooks-libraries' => [['library' => 'libdhcp_lease_cmds.so'],
				['library' => 'libdhcp_run_script.so', 'parameters' => ['name' => Dhcp6Server::HOOK_SCRIPT, 'sync' => false]]],
			'lease-database' => ['type' => 'memfile', 'persist' => true, 'name' => $leaseFile],
			'control-sockets' => [['socket-type' => 'unix', 'socket-name' => dirname($leaseFile) . '/control.sock']],
			'valid-lifetime' => $this->lifetime, 'max-valid-lifetime' => $this->maximum,
			'subnet4' => [['id' => 1, 'interface' => $this->device, 'subnet' => $this->network,
				'pools' => [['pool' => $this->pool->from . ' - ' . $this->pool->to]], 'option-data' => $options]],
		];
		if ($this->reservations) {
			$config['host-reservation-identifiers'] = ['hw-address', 'client-id'];
			$config['subnet4'][0]['reservations-out-of-pool'] = true;
			$config['subnet4'][0]['reservations'] = array_values(array_map(static fn(StaticMapping $row): array => $row->kea(), $this->reservations));
		}
		return json_encode(['Dhcp4' => $config], JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
	}

	/** Clients get the system domain, as 1.2 sent it (the per-LAN `domain` override is not offered yet). */
	private static function domainName(DOMDocument $doc): ?string {
		$value = trim((string)(new DOMXPath($doc))->evaluate('string(/freesense/system/domain)'));
		return $value !== '' && TextFormat::DnsDomain->accepts($value) ? $value : null;
	}

	public static function dnsServers(DOMDocument $doc, LanSettings $settings, string $address): array {
		if ($settings->dns !== []) { return $settings->dns; }
		$resolver = ResolverSettings::fromDocument($doc);
		if ($resolver->enabled && $resolver->listen === 'lo0,lan') {
			return [$address];
		}
		$servers = [];
		foreach ((new DOMXPath($doc))->query('/freesense/system/dnsserver') as $field) {
			$value = XmlFields::text($field);
			if (!TextFormat::Ipv6->accepts($value)) {
				LanSettings::addDns($servers, $value);
			}
		}
		return $servers;
	}

}
