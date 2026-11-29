<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use DOMDocument;
use DOMXPath;
use FreeSense\Config\XmlFields;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Network\Interfaces\Ipv6Runtime;
use FreeSense\Network\Interfaces\StaticIpv6;
use FreeSense\System\Networking\NetworkingSettings;
use InvalidArgumentException;

/*
 * Compile the explicitly supported part of the fresh resolver configuration. System > Advanced > Networking applies here:
 * with "Allow IPv6" off the resolver neither listens, answers nor forwards over IPv6 (`do-ip6: no`, the pinned unbound.inc),
 * and the firewall's own name (`system/hostname`.`system/domain`, the pinned local host entry) resolves to its LAN addresses,
 * the IPv6 one only without "IPv6 DNS entry" (`ipv6dontcreatelocaldns`).
 *
 * DNS rebinding protection is on unless Admin Access disables it (`system/webgui/nodnsrebindcheck`): private addresses are
 * removed from upstream answers, except for the domains of domain overrides (the pinned unbound.inc). Local data is unaffected.
 * Messages go to the system log as `unbound` at the saved Log Level.
 */
final readonly class ResolverConfig {
	/** The pinned unbound.inc list: private and link-local ranges, with their IPv4-mapped forms. */
	private const array PRIVATE_ADDRESSES = ['127.0.0.0/8', '10.0.0.0/8', '::ffff:a00:0/104', '172.16.0.0/12', '::ffff:ac10:0/108',
		'169.254.0.0/16', '::ffff:a9fe:0/112', '192.168.0.0/16', '::ffff:c0a8:0/112', 'fd00::/8', 'fe80::/10'];

	private function __construct(public ?string $lanAddress, private ?string $network,
		private bool $loopback6, private ?string $lan6, private array $hosts, private array $forwarders, private array $zones, private bool $tls,
			private array $options, private array $accessRules, public bool $dnssec, private bool $ipv6 = true, private bool $leases = false,
			private bool $openvpnClients = false, private bool $rebindingProtection = true) {}

	public static function fromDocument(DOMDocument $doc, InterfaceSnapshot $interfaces): ?self {
		$settings = ResolverSettings::fromDocument($doc);
		if (!$settings->enabled) {
			return null;
		}
		$lan = null;
		$network = null;
		$lan6 = null;
		$loopback = $interfaces->devices['lo0'] ?? [];
		$networking = NetworkingSettings::fromDocument($doc);
		$ipv6 = $networking->flag('ipv6allow');
		$loopback6 = $ipv6 && in_array('UP', $loopback['flags'] ?? [], true) && in_array('LOOPBACK', $loopback['flags'], true)
			&& !in_array('IFDISABLED', $interfaces->nd6Options['lo0'] ?? [], true)
			&& array_any($loopback['inet6'], static fn(array $entry): bool => $entry['address'] === '::1'
				&& $entry['prefix'] === 128 && $entry['flags'] === []);
		if ($settings->listen === 'lo0,lan') {
			$binding = InterfaceBinding::forRole($doc, 'lan');
			[$lan, $prefix] = $binding->activeStaticIpv4($interfaces);
			$network = LanAddress::network("$lan/$prefix");
			$static = StaticIpv6::fromDocument($doc);
			if ($static !== null && $ipv6) {
				Ipv6Runtime::requireReadyAddress($interfaces, $binding->device, $static->lan);
				$lan6 = $static->lan;
			}
		}
		foreach ($interfaces->devices as $device) {
			$local = array_column([...$device['inet'], ...$device['inet6']], 'address');
			$settings->checkUpstreams(array_map(static fn(string $ip): string => inet_ntop(inet_pton(explode('%', $ip, 2)[0])), $local));
		}
		$own = self::ownHost($doc, $lan, $networking->flag('ipv6dontcreatelocaldns') ? null : $lan6);
		return new self($lan, $network, $loopback6, $lan6, [...$own, ...DhcpRegistration::records($doc, $settings->hosts)], $settings->forwarders,
			$settings->zones, $settings->tls, $settings->options, $settings->accessRules, $settings->dnssec, $ipv6,
			\FreeSense\Dhcp\LeaseRegistration::wanted($doc), \FreeSense\Vpn\OpenVpn\ClientRegistration::wanted($doc),
			!(new DOMXPath($doc))->evaluate('boolean(/freesense/system/webgui/nodnsrebindcheck)'));
	}

	/**
	 * The pinned local host entry: the firewall's fully qualified name on the LAN addresses the resolver serves. Without a
	 * valid host name and domain, or without a LAN listener, there is none.
	 * @return list<array{0:string,1:list<string>}>
	 */
	private static function ownHost(DOMDocument $doc, ?string $lan, ?string $lan6): array {
		if ($lan === null) {
			return [];
		}
		$system = (new DOMXPath($doc))->query('/freesense/system')->item(0);
		try {
			$host = $system === null ? null : XmlFields::optionalText($system, 'hostname');
			$domain = $system === null ? null : XmlFields::optionalText($system, 'domain');
			if ($host === null || $host === '' || $domain === null || $domain === '') {
				return [];
			}
			$name = HostOverrides::name(['host' => $host, 'domain' => $domain]);
		} catch (InvalidArgumentException) {
			return [];
		}
		return [[$name, $lan6 === null ? [$lan] : [$lan, $lan6]]];
	}

	public function render(string $directory): string {
		if (!preg_match('~\A/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*/)*[A-Za-z0-9_-][A-Za-z0-9._-]*\z~', $directory)
			|| strlen($directory . '/control.sock') > 103) {
			throw new InvalidArgumentException('Invalid resolver runtime directory.');
		}
		$upstreams = $this->forwarders;
		foreach ($this->zones as $zone) {
			array_push($upstreams, ...$zone['servers']);
		}
		$useIpv6 = $this->ipv6 && ($this->loopback6 || $this->lan6 !== null || array_any($upstreams, static fn(string $upstream): bool => str_contains($upstream, ':')));
		$lines = ['server:', '  interface: 127.0.0.1', '  do-ip6: ' . ($useIpv6 ? 'yes' : 'no'), '  so-reuseport: no', '  chroot: ""',
			'  directory: "/"', '  username: "unbound"', '  use-syslog: yes', '  log-identity: "unbound"',
			'  pidfile: ""', '  module-config: "' . ($this->dnssec ? 'validator iterator' : 'iterator') . '"'];
		if ($this->dnssec) $lines[] = '  auto-trust-anchor-file: "' . DnssecTrust::file() . '"';
		array_push($lines, ...ResolverOptions::lines($this->options, $this->dnssec));
		if ($this->loopback6) {
			$lines[] = '  interface: ::1';
		}
		if ($this->lan6 !== null) {
			$lines[] = '  interface: ' . $this->lan6;
		}
		if ($this->lanAddress !== null) {
			$lines[] = '  interface: ' . $this->lanAddress;
		}
		ResolverAccessPolicy::append($lines, $this->accessRules, isset($this->options[ResolverOptions::MANUAL_ACCESS]), $this->network,
			$this->lan6 === null ? null : StaticIpv6::network($this->lan6), $useIpv6, $this->loopback6);
		if ($this->rebindingProtection) {
			foreach (self::PRIVATE_ADDRESSES as $range) {
				$lines[] = '  private-address: ' . $range;
			}
		}
		foreach (array_keys($this->zones) as $zone) {
			if ($this->rebindingProtection) $lines[] = "  private-domain: \"$zone.\"";
			if ($this->dnssec) $lines[] = "  domain-insecure: \"$zone.\"";
			$lines[] = "  local-zone: \"$zone.\" transparent";
		}
		if (($this->tls && $this->forwarders !== []) || array_any($this->zones, static fn(array $zone): bool => $zone['tls'])) {
			$lines[] = '  tls-system-cert: yes';
		}
		$reverse = [];
		foreach ($this->hosts as [$name, $addresses]) {
			foreach ($addresses as $address) {
				$type = str_contains($address, ':') ? 'AAAA' : 'A';
				$lines[] = "  local-data: \"$name. $type $address\"";
				if (!isset($reverse[$address])) {
					$lines[] = "  local-data-ptr: \"$address $name.\"";
					$reverse[$address] = true;
				}
			}
		}
		if ($this->leases) {
			// Names of active DHCP leases (Dhcp\LeaseRegistration); the running resolver also receives them without a reload.
			$lines[] = '  include: "' . \FreeSense\Dhcp\LeaseRegistration::INCLUDE . '"';
		}
		if ($this->openvpnClients) {
			// Names of connected OpenVPN clients (Vpn\OpenVpn\ClientRegistration, the pinned learn-address registration).
			$lines[] = '  include: "' . \FreeSense\Vpn\OpenVpn\ClientRegistration::INCLUDE . '"';
		}
		$zones = $this->zones;
		if ($this->forwarders !== []) {
			$servers = [];
			foreach ($this->forwarders as $endpoint) {
				[$address, $identity] = array_pad(explode('#', $endpoint, 2), 2, null);
				$servers[] = $address . ($this->tls ? '@853' . ($identity === null ? '' : '#' . $identity) : '');
			}
			$zones['.'] = ['tls' => $this->tls, 'servers' => $servers];
		}
		foreach ($zones as $name => $zone) {
			array_push($lines, 'forward-zone:', '  name: "' . $name . '"', '  forward-first: no');
			if ($zone['tls']) {
				$lines[] = '  forward-tls-upstream: yes';
			}
			foreach ($zone['servers'] as $address) {
				$lines[] = '  forward-addr: ' . $address;
			}
		}
		array_push($lines, 'remote-control:', '  control-enable: yes', '  control-use-cert: no',
			'  control-interface: "' . $directory . '/control.sock"');
		return implode("\n", $lines) . "\n";
	}
}
