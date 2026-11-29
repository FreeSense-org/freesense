<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\RouterAdvertisement;

use FreeSense\Network\Dhcp6\Dhcp6ClientSettings;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\StaticIpv6;
use FreeSense\Network\Interfaces\StfTunnel;
use FreeSense\Network\IpLiteral;
use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Firewall\Automatic\NeighborDiscovery;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/**
 * Own the advertisement settings of one interface and the exact source selected by the appliance. As pinned services_radvd.php every
 * interface with IPv6 has its own settings (`role`): the binding lives in a `router-advertisement` element (the LAN one without a
 * `role` attribute, as before), the pinned options in dhcpdv6/<role>.
 */
final readonly class RouterAdvertisement {
	/** Pinned services_radvd.php Router Mode values: router, unmanaged, managed, assist, stateless_dhcp, disabled. */
	public const array MODES = ['router', 'unmanaged', 'managed', 'assist', 'stateless_dhcp', 'disabled'];
	public const array PRIORITIES = ['low', 'normal', 'high'];
	public const int MAX_DNS = 4;
	/** The network of a LAN that tracks a DHCPv6 WAN (`track6`): learned at run time, advertised as radvd "prefix ::/64". */
	public const string TRACKED = 'dynamic';

	/**
	 * @param list<string> $rdnss effective RDNSS servers (explicit, mirrored DHCPv6, resolver or system)
	 * @param ?string $dnssl effective DNSSL line (domain then search list) or null
	 */
	private function __construct(public string $mode, public string $priority, public array $dns,
		public ?string $device, public ?string $network, public ?string $source,
		public RouterAdvertisementOptions $options = new RouterAdvertisementOptions(), public array $rdnss = [], public ?string $dnssl = null,
		public string $role = 'lan', public ?int $mtu = null) {}

	public static function validRole(string $role): bool {
		return InterfaceBinding::validInternalRole($role);
	}

	/** The binding element of one interface: the LAN one has no `role` attribute (the format before per-interface settings). */
	private static function section(DOMDocument $doc, string $role = 'lan'): ?DOMElement {
		if (!self::validRole($role)) {
			throw new InvalidArgumentException('Unknown router advertisement interface.');
		}
		$found = null;
		foreach ((new DOMXPath($doc))->query('/*/*[local-name()="router-advertisement"]') as $node) {
			if ($node->namespaceURI !== null) {
				throw new InvalidArgumentException('Invalid router advertisement section.');
			}
			if (($node->hasAttribute('role') ? $node->getAttribute('role') : 'lan') !== $role) {
				continue;
			}
			if ($found !== null) {
				throw new InvalidArgumentException('Expected a single router advertisement section per interface.');
			}
			$found = $node;
		}
		return $found;
	}

	/** @return list<string> roles with a saved binding element, in document order */
	public static function savedRoles(DOMDocument $doc): array {
		$roles = [];
		foreach ((new DOMXPath($doc))->query('/*/*[local-name()="router-advertisement"]') as $node) {
			$role = $node->hasAttribute('role') ? $node->getAttribute('role') : 'lan';
			if (self::validRole($role) && !in_array($role, $roles, true)) {
				$roles[] = $role;
			}
		}
		return $roles;
	}

	private static function fields(string $mode, string $priority, array $dns): array {
		if (!in_array($mode, self::MODES, true)) {
			throw new InvalidField('mode', 'Invalid Router Mode.');
		}
		if (!in_array($priority, self::PRIORITIES, true)) {
			throw new InvalidField('priority', 'Choose a supported router priority.');
		}
		if (!array_is_list($dns) || count($dns) > self::MAX_DNS) {
			throw new InvalidField('dns', 'Supply up to four IPv6 resolver addresses.');
		}
		$unique = [];
		foreach ($dns as $server) {
			if (!is_string($server) || !TextFormat::Ipv6RoutedHost->accepts($server)) {
				throw new InvalidField('dns', 'Each resolver must be a global or unique-local IPv6 address.');
			}
			$address = inet_ntop(inet_pton($server));
			if (isset($unique[$address])) {
				throw new InvalidField('dns', 'Each IPv6 resolver may appear once.');
			}
			$unique[$address] = true;
		}
		return array_keys($unique);
	}

	public static function validateLink(string $device, string $network, string $source): void {
		$prefix = IpLiteral::parse($network);
		$host = IpLiteral::parse($source);
		// `dynamic`: a LAN that tracks a DHCPv6 WAN advertises whatever /64 it currently holds from the delegated prefix.
		$dynamic = $network === self::TRACKED;
		if (!InterfaceBinding::validDevice($device) || (!$dynamic && ($prefix?->prefix !== 64 || !$prefix->isRoutedIpv6()
			|| !$prefix->isNetwork() || $prefix->selector() !== $network)) || !$host?->isIpv6Gateway()
			|| $host->isRoutedIpv6() || $host->selector() !== $source) {
			throw new InvalidArgumentException('Invalid LAN router advertisement interface, prefix or link-local source.');
		}
	}

	public static function fromDocument(DOMDocument $doc, string $role = 'lan'): self {
		$node = self::section($doc, $role);
		$stored = RouterAdvertisementOptions::read($doc, $role);
		if ($node === null) {
			return new self('disabled', 'normal', [], null, null, null, $stored['options'], role: $role);
		}
		$mode = $node->getAttribute('mode');
		$priority = $node->getAttribute('priority');
		$enabled = $mode !== 'disabled';
		$extra = $node->hasAttribute('role') ? 1 : 0;
		if (!$node->hasAttribute('mode') || !$node->hasAttribute('priority') || $node->attributes->length !== ($enabled ? 5 : 2) + $extra) {
			throw new InvalidArgumentException('Invalid router advertisement attributes.');
		}
		$fields = [];
		foreach ($node->childNodes as $child) {
			if ($child->nodeType === XML_TEXT_NODE && trim($child->textContent) === '') {
				continue;
			}
			if (!$child instanceof DOMElement || $child->tagName !== 'dns' || $child->namespaceURI !== null || $child->hasAttributes()
				|| $child->childNodes->length !== 1 || $child->firstChild->nodeType !== XML_TEXT_NODE || count($fields) >= self::MAX_DNS) {
				throw new InvalidArgumentException('Invalid stored router advertisement resolver.');
			}
			$fields[] = $child->textContent;
		}
		$dns = self::fields($mode, $priority, $fields);
		if ($dns !== $fields) {
			throw new InvalidArgumentException('Stored IPv6 resolver addresses must be canonical.');
		}
		if (!$enabled) {
			return new self($mode, $priority, $dns, null, null, null, $stored['options'], role: $role);
		}
		$device = $node->getAttribute('device');
		$network = $node->getAttribute('network');
		$source = $node->getAttribute('source');
		self::validateLink($device, $network, $source);
		[$rdnss, $dnssl] = self::dnsOptions($doc, $stored['options'], $dns, $network, $role);
		return new self($mode, $priority, $dns, $device, $network, $source, $stored['options'], $rdnss, $dnssl, $role, self::mtu($doc, $role, $device));
	}

	/**
	 * Pinned AdvLinkMTU: the interface MTU (get_interface_mtu()), 1280 when it cannot be read. The configured MTU of the interface is
	 * what netif applies, so it is used first; otherwise the live MTU of the device.
	 */
	private static function mtu(DOMDocument $doc, string $role, string $device): int {
		$configured = trim((new DOMXPath($doc))->evaluate("string(/freesense/interfaces/$role/mtu)"));
		if (preg_match('/\A[0-9]{3,5}\z/', $configured) && (int)$configured >= 1280 && (int)$configured <= 65535) {
			return (int)$configured;
		}
		static $live = [];
		if (!array_key_exists($device, $live)) {
			try {
				$value = (new SnapshotCollector())->collect($device)->devices[$device]['mtu'] ?? null;
				$live[$device] = is_int($value) && $value >= 1280 ? $value : 1280;
			} catch (\Throwable) {
				$live[$device] = 1280;
			}
		}
		return $live[$device];
	}

	/**
	 * Pinned RDNSS and DNSSL sources (services_radvd_configure()): explicit RA servers, or the DHCPv6 servers when mirrored, else the
	 * LAN address when the DNS Resolver is enabled, else the system IPv6 DNS servers (at most four); DNSSL is the DHCPv6 domain or the
	 * system domain, then the RA domain search list.
	 * @return array{0:list<string>,1:?string}
	 */
	private static function dnsOptions(DOMDocument $doc, RouterAdvertisementOptions $options, array $dns, string $network, string $role = 'lan'): array {
		if (!$options->dnsEnabled) {
			return [[], null];
		}
		$path = new DOMXPath($doc);
		$servers = [];
		$mirrored = [];
		foreach ($path->query("/freesense/dhcpdv6/$role/dnsserver") as $node) {
			if (TextFormat::Ipv6RoutedHost->accepts(trim($node->textContent))) {
				$mirrored[] = trim($node->textContent);
			}
		}
		if ($options->mirrorDhcp6 && $mirrored !== []) {
			$servers = $mirrored;
		} elseif (!$options->mirrorDhcp6 && $dns !== []) {
			$servers = $dns;
		} elseif ($path->query('/freesense/unbound/enable')->length > 0 || \FreeSense\Dns\Forwarder\ForwarderConfig::listensOn($doc, $role)) {
			if ($network !== self::TRACKED && $role === 'lan') {
				try {
					$lan = StaticIpv6::fromDocument($doc)?->lan;
				} catch (InvalidArgumentException) {
					$lan = null;
				}
				if ($lan !== null) {
					$servers = [$lan];
				}
			}
		} else {
			foreach ($path->query('/freesense/system/dnsserver') as $node) {
				if (TextFormat::Ipv6RoutedHost->accepts(trim($node->textContent))) {
					$servers[] = trim($node->textContent);
				}
			}
		}
		$domain = trim($path->evaluate("string(/freesense/dhcpdv6/$role/domain)")) ?: trim($path->evaluate('string(/freesense/system/domain)'));
		$search = array_values(array_filter(\FreeSense\Dhcp\Dhcp6Fields::searchList($options->domainSearchList),
			static fn(string $item): bool => TextFormat::DnsDomain->accepts($item)));
		$dnssl = $domain !== '' && TextFormat::DnsDomain->accepts($domain) ? implode(' ', [$domain, ...$search]) : null;
		return [array_slice(array_values(array_unique($servers)), 0, self::MAX_DNS), $dnssl];
	}

	/** Reading the operator's draft never inspects a live device or lease. */
	public static function snapshot(DOMDocument $doc, string $role = 'lan'): array {
		$current = self::fromDocument($doc, $role);
		try {
			$routing = StaticIpv6::fromDocument($doc);
		} catch (InvalidArgumentException) {
			$routing = null;
		}
		[$device, $network] = self::link($doc, $role, $routing);
		$bindingValid = $device !== null && ($current->mode === 'disabled' || ($current->device === $device && $current->network === $network));
		$stored = RouterAdvertisementOptions::read($doc, $role);
		$mode = $current->mode;
		$priority = $current->priority;
		$dns = $current->dns;
		// A 1.2 import keeps its Router Advertisement settings in dhcpdv6/lan until they are saved (and approved) here.
		$imported = self::section($doc, $role) === null && $stored['mode'] !== null && in_array($stored['mode'], self::MODES, true);
		if ($imported) {
			$mode = $stored['mode'];
			$priority = in_array($stored['priority'], self::PRIORITIES, true) ? $stored['priority'] : 'normal';
			$dns = array_values(array_filter($stored['dns'], static fn(string $ip): bool => TextFormat::Ipv6RoutedHost->accepts($ip)));
		}
		$revision = hash('sha256', "freesense-lan-router-advertisement-v2\n"
			. json_encode([$current->role === 'lan' ? null : $role, $current->mode, $current->priority, $current->dns, $current->device, $current->network,
				$current->source, $device, $network, $stored['options'], $imported], JSON_THROW_ON_ERROR));
		return ['revision' => $revision, 'interface' => $role, 'mode' => $mode, 'priority' => $priority, 'dns' => $dns,
			'device' => $device, 'network' => $network, 'source' => $current->source, 'bindingValid' => $bindingValid,
			'imported' => $imported, 'active' => $current->mode] + $stored['options']->fields();
	}

	/**
	 * The device and network one interface advertises: the LAN's static /64 (static IPv6 routing) or, for the LAN and every OPT interface
	 * that tracks a DHCPv6/6rd/6to4 WAN, the delegated /64 learned at run time. [null, null] when the interface carries no IPv6 yet.
	 * @return array{0:?string,1:?string}
	 */
	public static function link(DOMDocument $doc, string $role, ?StaticIpv6 $routing = null): array {
		if ($role === 'lan' && $routing !== null) {
			return [$routing->lanDevice, StaticIpv6::network($routing->lan)];
		}
		$tracked = $role === 'lan' ? self::trackedLan($doc) : self::trackedRole($doc, $role);
		return $tracked === null ? [null, null] : [$tracked, self::TRACKED];
	}

	/** @return list<array{role:string,device:string}> interfaces that track a WAN prefix (DHCPv6 prefix delegation, 6rd, 6to4) */
	private static function trackers(DOMDocument $doc): array {
		$trackers = [];
		foreach (Dhcp6ClientSettings::fromDocument($doc) as $client) {
			if ($client->role === 'wan') array_push($trackers, ...$client->trackers);
		}
		foreach (StfTunnel::fromDocument($doc) as $tunnel) {
			if ($tunnel['role'] === 'wan') array_push($trackers, ...$tunnel['trackers']);
		}
		return $trackers;
	}

	/** The device of an OPT interface that tracks a WAN prefix, else null. */
	public static function trackedRole(DOMDocument $doc, string $role): ?string {
		if ($role === 'lan') {
			return self::trackedLan($doc);
		}
		foreach (self::trackers($doc) as $tracker) {
			if (($tracker['role'] ?? null) === $role && is_string($tracker['device'] ?? null)) {
				return $tracker['device'];
			}
		}
		return null;
	}

	/** @return list<string> the interfaces the Router Advertisements page offers: the LAN plus every interface with IPv6 or saved settings */
	public static function offeredRoles(DOMDocument $doc): array {
		$roles = ['lan'];
		foreach (self::trackers($doc) as $tracker) {
			if (is_string($tracker['role'] ?? null) && self::validRole($tracker['role'])) {
				$roles[] = $tracker['role'];
			}
		}
		return array_values(array_unique([...$roles, ...self::savedRoles($doc)]));
	}

	/** Receive only netif's unique, usable link-local address on the exact assigned LAN. */
	public static function sourceFromDevices(array $devices, string $device): string {
		return InterfaceBinding::linkLocalSource($devices, $device);
	}

	/** @param array<string,mixed>|null $options the pinned option fields (RouterAdvertisementOptions::fromFields); null keeps the saved ones */
	public static function edit(DOMDocument $doc, string $revision, string $mode, string $priority, array $dns, ?callable $observe = null,
		?array $options = null, string $role = 'lan'): array {
		$snapshot = self::snapshot($doc, $role);
		if ($revision !== $snapshot['revision']) {
			throw new DomainException('Router advertisement settings or the assigned LAN changed. Refresh the settings.');
		}
		$dns = self::fields($mode, $priority, $dns);
		$settings = $options === null ? RouterAdvertisementOptions::read($doc, $role)['options'] : RouterAdvertisementOptions::fromFields($options, $doc);
		$values = compact('mode', 'priority');
		if ($mode !== 'disabled') {
			$device = $snapshot['device'];
			$network = $snapshot['network'];
			if ($device === null || $network === null) {
				throw new InvalidField('mode', 'Router Advertisements can only be enabled on interfaces configured with static IPv6 or Track Interface.');
			}
			try {
				$source = $observe === null ? self::sourceFromDevices((new SnapshotCollector())->collect()->devices, $device) : $observe($device);
			} catch (DomainException | InvalidArgumentException) {
				throw new InvalidField('mode', 'Bring up the multicast-capable LAN with one usable link-local IPv6 address first.');
			}
			if (!is_string($source)) {
				throw new DomainException('Could not verify the LAN link-local source.');
			}
			self::validateLink($device, $network, $source);
			$values += compact('device', 'network', 'source');
		}
		$replacement = $doc->createElement('router-advertisement');
		if ($role !== 'lan') {
			$replacement->setAttribute('role', $role);
		}
		foreach ($values as $name => $value) {
			$replacement->setAttribute($name, $value);
		}
		foreach ($dns as $address) {
			$replacement->appendChild($doc->createElement('dns', $address));
		}
		$previous = self::section($doc, $role);
		if ($previous === null) {
			$doc->documentElement->appendChild($replacement);
		} else {
			$doc->documentElement->replaceChild($replacement, $previous);
		}
		$settings->write($doc, $role, $mode, $priority, $dns);
		return self::snapshot($doc, $role);
	}

	public function requireBinding(DOMDocument $doc): ?StaticIpv6 {
		if ($this->network === self::TRACKED) {
			if ($this->mode === 'disabled' || self::trackedRole($doc, $this->role) !== $this->device) {
				throw new DomainException('The saved interface no longer tracks a WAN prefix.');
			}
			return null;
		}
		$settings = $this->role === 'lan' ? StaticIpv6::fromDocument($doc) : null;
		if ($this->mode === 'disabled' || $settings === null || $settings->lanDevice !== $this->device
			|| StaticIpv6::network($settings->lan) !== $this->network) {
			throw new DomainException('The saved LAN no longer owns the advertised static IPv6 prefix.');
		}
		return $settings;
	}

	/** The LAN device when the LAN tracks the DHCPv6 WAN and the dynamic Neighbor Discovery policy applies, else null. */
	public static function trackedLan(DOMDocument $doc): ?string {
		$discovery = NeighborDiscovery::fromDocument($doc);
		if ($discovery === null || !$discovery->dynamic()) {
			return null;
		}
		// A LAN tracking a 6rd/6to4 WAN advertises its ::1/64 the same way.
		foreach (self::trackers($doc) as $tracker) {
			if ($tracker['role'] === 'lan' && $tracker['device'] === $discovery->lanDevice) {
				return $tracker['device'];
			}
		}
		return null;
	}

	/** radvd.conf for the saved mode, as pinned services_radvd_configure() (flags and prefix options per Router Mode). */
	public function render(): string {
		if ($this->mode === 'disabled') {
			throw new DomainException('LAN router advertisements are disabled.');
		}
		$o = $this->options;
		$priority = $this->priority === 'normal' ? 'medium' : $this->priority;
		$max = $o->maxInterval ?? 600;
		$lifetime = $o->routerLifetime ?? $max * 3;
		[$managed, $other] = match ($this->mode) { 'managed', 'assist' => ['on', 'on'], 'stateless_dhcp' => ['off', 'on'], default => ['off', 'off'] };
		[$onLink, $autonomous] = match ($this->mode) { 'managed' => ['on', 'off'], 'router' => ['off', 'off'], default => ['on', 'on'] };
		$lines = ["interface $this->device {", "\tAdvSendAdvert on;", "\tIgnoreIfMissing off;",
			"\tAdvRASrcAddress { $this->source; };", "\tMinRtrAdvInterval " . ($o->minInterval ?? 200) . ';', "\tMaxRtrAdvInterval $max;",
			"\tAdvDefaultLifetime $lifetime;", "\tAdvLinkMTU " . ($this->mtu ?? 1280)
				. ';', "\tAdvDefaultPreference $priority;", "\tAdvManagedFlag $managed;", "\tAdvOtherConfigFlag $other;",
			"\tprefix " . ($this->network === self::TRACKED ? '::/64' : $this->network) . " {", "\t\tAdvOnLink $onLink;", "\t\tAdvAutonomous $autonomous;",
			"\t\tAdvValidLifetime " . ($o->validLifetime ?? 86400) . ';', "\t\tAdvPreferredLifetime " . ($o->preferredLifetime ?? 14400) . ';',
			"\t\tDeprecatePrefix on;", "\t};"];
		foreach ($o->literalSubnets() as $subnet) {
			// Pinned: additional RA subnets take the mode's on-link/autonomous flags; stateless DHCP leaves the radvd defaults.
			$lines[] = "\tprefix $subnet {";
			$lines[] = "\t\tDeprecatePrefix on;";
			if ($this->mode !== 'stateless_dhcp') {
				$lines[] = "\t\tAdvOnLink $onLink;";
				$lines[] = "\t\tAdvAutonomous $autonomous;";
			}
			$lines[] = "\t};";
		}
		$lines[] = "\troute ::/0 { AdvRoutePreference $priority; AdvRouteLifetime $lifetime; RemoveRoute on; };";
		if ($o->pref64) {
			$lines[] = "\tnat64prefix " . ($o->pref64Prefix !== '' ? $o->pref64Prefix : RouterAdvertisementOptions::NAT64_WELLKNOWN)
				. ' { AdvValidLifetime ' . ($o->pref64Lifetime ?? $max * 3) . '; };';
		}
		if ($this->rdnss !== []) {
			$lines[] = "\tRDNSS " . implode(' ', $this->rdnss) . ' { AdvRDNSSLifetime ' . ($max * 3) . '; FlushRDNSS on; };';
		}
		if ($this->dnssl !== null) {
			$lines[] = "\tDNSSL $this->dnssl { AdvDNSSLLifetime " . ($max * 3) . '; };';
		}
		$lines[] = '};';
		return implode("\n", $lines) . "\n";
	}
}
