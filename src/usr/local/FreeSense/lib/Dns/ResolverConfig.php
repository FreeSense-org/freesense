<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use DOMDocument;
use DOMXPath;
use FreeSense\Config\XmlFields;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Network\Interfaces\Ipv6Runtime;
use FreeSense\Network\Interfaces\StaticIpv6;
use FreeSense\System\Networking\NetworkingSettings;
use InvalidArgumentException;

/*
 * Compile the explicitly supported part of the resolver configuration. The resolver always answers on the firewall itself
 * and on the selected "Network Interfaces" (ResolverInterfaces); `all` listens on every address and relies on the access
 * control, which refuses everything but the internal networks (ResolverClientNetworks). A WAN is never answered unless an
 * access list says so. "Outgoing Network Interfaces" selects the source addresses of upstream queries. System > Advanced > Networking applies here:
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

	/** Parts of the well-known NAT64 prefix that stand for non-global IPv4 networks (the pinned `_nat64reserved_` table). */
	private const array NAT64_NON_GLOBAL = ['0/104', 'a00:0/104', '6440:0/106', '7f00:0/104', 'a9fe:0/112', 'ac10:0/108', 'c000:0/120',
		'c000:200/120', 'c058:6300/120', 'c0a8:0/112', 'c612:0/111', 'c633:6400/120', 'cb00:7100/120', 'e000:0/100', 'f000:0/100', 'ffff:ffff/128'];

	/** @param list<string> $listeners addresses besides the loopback @param ?list<string> $outgoing source addresses, null for any */
	private function __construct(public array $listeners, private bool $automatic, private array $networks, private ?array $outgoing,
		private bool $refuseRecursion, private bool $loopback6, private array $hosts, private array $forwarders, private array $zones, private bool $tls,
			private array $options, private array $accessRules, public bool $dnssec, private bool $ipv6 = true, private bool $leases = false,
			private bool $openvpnClients = false, private bool $rebindingProtection = true,
			private ResolverListener $listener = new ResolverListener(), public array $tlsFiles = [], private ?array $zone = null,
			private array $dns64 = [], private array $custom = []) {}

	public static function fromDocument(DOMDocument $doc, InterfaceSnapshot $interfaces): ?self {
		$settings = ResolverSettings::fromDocument($doc);
		if (!$settings->enabled) {
			return null;
		}
		$loopback = $interfaces->devices['lo0'] ?? [];
		$networking = NetworkingSettings::fromDocument($doc);
		$ipv6 = $networking->flag('ipv6allow');
		$loopback6 = $ipv6 && in_array('UP', $loopback['flags'] ?? [], true) && in_array('LOOPBACK', $loopback['flags'], true)
			&& !in_array('IFDISABLED', $interfaces->nd6Options['lo0'] ?? [], true)
			&& array_any($loopback['inet6'], static fn(array $entry): bool => $entry['address'] === '::1'
				&& $entry['prefix'] === 128 && $entry['flags'] === []);
		$automatic = in_array(ResolverInterfaces::ALL, $settings->listen, true);
		if (!$automatic && in_array('lan', $settings->listen, true)) {
			// The selected LAN must be there: a resolver that silently leaves its clients out is a failed start.
			$binding = InterfaceBinding::forRole($doc, 'lan');
			$binding->activeStaticIpv4($interfaces);
			$static = StaticIpv6::fromDocument($doc);
			if ($static !== null && $ipv6) {
				Ipv6Runtime::requireReadyAddress($interfaces, $binding->device, $static->lan);
			}
		}
		$selected = $automatic ? array_keys(InterfaceBinding::selectableBindings($doc)) : $settings->listen;
		$listeners = $lan = [];
		foreach ($selected as $entry) {
			foreach (ResolverInterfaces::addresses($doc, $entry, $interfaces, $ipv6) as $row) {
				$listeners[$row['address']] = true;
				if ($row['role'] === 'lan') {
					$lan[str_contains($row['address'], ':') ? 6 : 4] = $row['address'];
				}
			}
		}
		$listeners = array_keys($listeners);
		$outgoing = null;
		$refuse = false;
		if (!in_array(ResolverInterfaces::ALL, $settings->outgoing, true)) {
			$sources = [];
			foreach ($settings->outgoing as $entry) {
				if ($entry === ResolverInterfaces::LOCALHOST) {
					$sources['127.0.0.1'] = true;
					continue;
				}
				foreach (ResolverInterfaces::addresses($doc, $entry, $interfaces, $ipv6) as $row) {
					// A link-local source cannot reach an upstream.
					if (!str_contains($row['address'], '%')) $sources[$row['address']] = true;
				}
			}
			// As 1.2: with none of them available any interface is used, unless strict binding refuses recursion instead.
			$outgoing = $sources === [] ? null : array_keys($sources);
			$refuse = $sources === [] && $settings->strictOutgoing;
		}
		foreach ($interfaces->devices as $device) {
			$local = array_column([...$device['inet'], ...$device['inet6']], 'address');
			$settings->checkUpstreams(array_map(static fn(string $ip): string => inet_ntop(inet_pton(explode('%', $ip, 2)[0])), $local));
		}
		$answers = $automatic || $listeners !== [];
		$own = isset($settings->options[ResolverOptions::NO_HOST_ENTRIES]) ? []
			: self::ownHost($doc, $lan[4] ?? null, $networking->flag('ipv6dontcreatelocaldns') ? null : ($lan[6] ?? null));
		// The pinned System Domain Local Zone Type; "transparent" is Unbound's own behaviour.
		$zone = null;
		$domain = strtolower(trim((new DOMXPath($doc))->evaluate('string(/freesense/system/domain)')));
		if ($settings->listener->zoneType !== 'transparent' && !isset($settings->options[ResolverOptions::NO_HOST_ENTRIES])
			&& \FreeSense\Validation\TextFormat::DnsDomain->accepts($domain)) {
			$zone = [$domain, $settings->listener->zoneType];
		}
		return new self($listeners, $automatic, $answers ? ResolverClientNetworks::allowed($doc, $settings->listen, $interfaces, $ipv6) : [],
			$outgoing, $refuse, $loopback6, [...$own, ...DhcpRegistration::records($doc, $settings->hosts)], self::upstreams($doc, $settings, $interfaces),
			$settings->zones, $settings->tls, $settings->options, $settings->accessRules, $settings->dnssec, $ipv6,
			\FreeSense\Dhcp\LeaseRegistration::wanted($doc), \FreeSense\Vpn\OpenVpn\ClientRegistration::wanted($doc),
			!(new DOMXPath($doc))->evaluate('boolean(/freesense/system/webgui/nodnsrebindcheck)'), $settings->listener,
			$settings->listener->tls ? $settings->listener->material($doc) : [], $zone, self::dns64($doc, $settings, $interfaces, $ipv6),
			ResolverCustomOptions::lines($settings->customOptions));
	}

	/**
	 * The upstreams of the root forward zone: the saved forwarders and, in forwarding mode, the System DNS servers (the saved
	 * ones and those learned from WAN DHCP/PPP or a VPN while "DNS Server Override" allows it). A learned server that is this
	 * firewall itself, scoped, or not a unicast address is skipped rather than refused: the lease decides it, not the operator.
	 * @return list<string>
	 */
	public static function upstreams(DOMDocument $doc, ResolverSettings $settings, InterfaceSnapshot $interfaces, string $root = ''): array {
		$servers = $settings->forwarders;
		if (!$settings->forwardSystem) {
			return $servers;
		}
		$known = array_map(static fn(string $endpoint): string => explode('#', $endpoint, 2)[0], $servers);
		$local = [];
		foreach ($interfaces->devices as $device) {
			foreach ([...$device['inet'], ...$device['inet6']] as $entry) {
				$local[] = inet_ntop(inet_pton(explode('%', $entry['address'], 2)[0]));
			}
		}
		$names = [];
		try {
			foreach (\FreeSense\System\GeneralSettings::fromDocument($doc)->dnsServers as $entry) {
				$names[$entry->address] = $entry->hostname;
			}
		} catch (\Throwable) {
			// Unreadable General Setup: no TLS names.
		}
		foreach (Forwarder\ForwarderConfig::systemServers($doc, $root) as $address) {
			$server = str_contains($address, '%') ? null : SystemNameServers::address($address);
			if ($server === null || str_starts_with($server, '127.') || $server === '::1' || in_array($server, $known, true) || in_array($server, $local, true)) {
				continue;
			}
			$identity = $settings->tls ? ($names[$address] ?? null) : null;
			$servers[] = $server . ($identity !== null && \FreeSense\Validation\TextFormat::Hostname->accepts($identity) ? '#' . strtolower($identity) : '');
			$known[] = $server;
		}
		return $servers;
	}

	/**
	 * The pinned DNS64 setup: the prefix, and unless "DNS64 for Localhost" the firewall's own addresses get no synthesized
	 * answers (response-ip tags). With the well-known prefix, addresses that stand for non-global IPv4 networks are dropped.
	 * @return array{prefix?:string,excluded?:list<string>,reserved?:bool}
	 */
	private static function dns64(DOMDocument $doc, ResolverSettings $settings, InterfaceSnapshot $interfaces, bool $ipv6): array {
		if (!($settings->dns64['enable'] ?? false)) {
			return [];
		}
		$override = (new DOMXPath($doc))->evaluate('boolean(/freesense/system/allow_nat64_prefix_override)');
		$prefix = $override && $settings->dns64['prefix'] !== '' ? $settings->dns64['prefix'] : ResolverOptions::NAT64_PREFIX;
		$excluded = [];
		if (!$settings->dns64['localhost']) {
			foreach ($interfaces->devices as $device) {
				foreach ([...$device['inet'], ...($ipv6 ? $device['inet6'] : [])] as $row) {
					if (!str_contains($row['address'], '%') && !str_starts_with(strtolower($row['address']), 'fe80:')) {
						$excluded[$row['address'] . (str_contains($row['address'], ':') ? '/128' : '/32')] = true;
					}
				}
			}
		}
		return ['prefix' => $prefix, 'excluded' => array_keys($excluded), 'reserved' => !$override];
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
		$useIpv6 = $this->ipv6 && ($this->loopback6 || array_any([...$upstreams, ...$this->listeners, ...($this->outgoing ?? [])],
			static fn(string $address): bool => str_contains($address, ':')));
		$tls = $this->listener->tls;
		$module = ($this->dnssec ? 'validator ' : '') . 'iterator';
		if (isset($this->dns64['prefix'])) {
			$module = 'dns64 ' . $module;
			if ($this->dns64['excluded'] !== [] || $this->dns64['reserved']) $module = "respip $module";
		}
		$lines = ['server:', $this->automatic ? '  interface-automatic: yes' : '  interface: 127.0.0.1',
			'  do-ip6: ' . ($useIpv6 ? 'yes' : 'no'), '  so-reuseport: no', '  chroot: ""',
			'  directory: "/"', '  username: "unbound"', '  use-syslog: yes', '  log-identity: "unbound"',
			'  pidfile: ""', '  module-config: "' . $module . '"'];
		if ($this->listener->port !== 53) $lines[] = '  port: ' . $this->listener->port;
		if ($tls) {
			// The fingerprint makes a renewed certificate a new configuration.
			array_push($lines, '  # fs-resolver-tls ' . hash('sha256', implode("\0", $this->tlsFiles)), '  tls-port: ' . $this->listener->tlsPort,
				'  tls-service-pem: "' . $directory . '/tls.pem"', '  tls-service-key: "' . $directory . '/tls.key"');
			if ($this->automatic) {
				$lines[] = '  interface-automatic-ports: "' . $this->listener->port . ' ' . $this->listener->tlsPort . '"';
			}
		}
		if ($this->dnssec) $lines[] = '  auto-trust-anchor-file: "' . DnssecTrust::file() . '"';
		array_push($lines, ...ResolverOptions::lines($this->options, $this->dnssec));
		if (!$this->automatic) {
			if ($this->loopback6) {
				$lines[] = '  interface: ::1';
			}
			foreach ($this->listeners as $address) {
				$lines[] = '  interface: ' . $address;
				if ($tls) {
					$lines[] = '  interface: ' . $address . '@' . $this->listener->tlsPort;
				}
			}
		}
		foreach ($this->outgoing ?? [] as $address) {
			$lines[] = '  outgoing-interface: ' . $address;
		}
		if ($this->refuseRecursion) {
			$lines[] = '  local-zone: "." refuse';
		}
		ResolverAccessPolicy::append($lines, $this->accessRules, isset($this->options[ResolverOptions::MANUAL_ACCESS]), $this->networks,
			$useIpv6, $this->loopback6);
		if (isset($this->dns64['prefix'])) {
			$prefix = $this->dns64['prefix'];
			$lines[] = "  dns64-prefix: $prefix";
			if ($this->dns64['reserved']) {
				foreach (self::NAT64_NON_GLOBAL as $range) {
					$lines[] = "  response-ip: 64:ff9b::$range redirect";
				}
			}
			if ($this->dns64['excluded'] !== []) {
				array_push($lines, '  define-tag: "dns64"', "  response-ip-tag: $prefix \"dns64\"");
				foreach ($this->dns64['excluded'] as $own) {
					// A tag entry needs an access entry of its own, or Unbound refuses the address.
					if (!array_any($lines, static fn(string $line): bool => str_starts_with($line, "  access-control: $own "))) {
						$lines[] = "  access-control: $own allow";
					}
					array_push($lines, "  access-control-tag: $own \"dns64\"", "  access-control-tag-action: $own \"dns64\" redirect");
				}
			}
		}
		if ($this->zone !== null) {
			$lines[] = '  local-zone: "' . $this->zone[0] . '." ' . $this->zone[1];
		}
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
		array_push($lines, ...$this->custom);
		array_push($lines, 'remote-control:', '  control-enable: yes', '  control-use-cert: no',
			'  control-interface: "' . $directory . '/control.sock"');
		return implode("\n", $lines) . "\n";
	}
}
