<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Automatic;

use FreeSense\Firewall\Activation\PolicyPreview;
use FreeSense\Firewall\IngressLinks;
use DOMDocument;
use DOMXPath;
use FreeSense\Network\VirtualIp\CarpStatus;
use FreeSense\Dhcp\Dhcp6Settings;
use FreeSense\Dhcp\RelaySettings;
use FreeSense\Dhcp\ScopeSettings;
use FreeSense\Dhcp\ServerInterfaces;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\Routing\Ipv6Router;
use FreeSense\Network\Routing\StaticRouting;
use InvalidArgumentException;
use Throwable;

/**
 * The automatic rules of the 1.2 default rule set that the rest of the engine does not already own (see
 * planning/default-rules.md for the full comparison):
 *
 * - quick blocks right after the loopback pass: IPv4 link-local (169.254.0.0/16) in both directions unless System >
 *   Advanced > Firewall & NAT "Disable blocking of IPv4 link-local" (`no_apipa_block`) is set, and TCP/UDP from or to port 0
 *   (IPv6 too while IPv6 is allowed);
 * - anti-spoofing per assigned interface with an IPv4 address (1.2 generated `antispoof` for every one of them): non-quick
 *   blocks of the interface network arriving elsewhere and of the interface's own addresses arriving from outside, written as
 *   the single native rules PF expands `antispoof` into (IPv6: only the own-address rule, as PF does for link-local);
 * - "Bypass firewall rules for traffic on the same interface" (`/filter/bypassstaticroutes`): sloppy-state quick passes between
 *   each enabled static route network and the subnet of its gateway's interface, on that interface;
 * - "Block bogon networks" per interface (`blockbogons`): quick blocks from the `<bogons>` table (and `<bogonsv6>` while IPv6 is
 *   allowed), whose members BogonTables loads after each activation;
 * - "ICMPv6 operation" (1.2), once an interface has an IPv6 type: unreachable, packet too big and neighbor
 *   solicitation/advertisement from and to anyone. The per-link neighbor rules only cover the link-local and configured
 *   prefixes, and a DHCPv6 address is a /128, so global neighbors were never resolved;
 * - "allow access to DHCP server" (1.2) on every interface with an enabled DHCPv4 server: the client broadcasts and
 *   renewals in, the server replies out;
 * - "allow access to DHCPv6 server" (1.2) on every interface that serves or relays DHCPv6: the client messages to the
 *   link-local and multicast addresses, which no other rule passes (Kea and dhcrelay6 use ordinary sockets);
 * - non-quick passes before the user rules, as in 1.2, so any later decision (a floating block too) wins: everything the firewall host itself sends (from its own
 *   addresses, IPv6 too while allowed), and, per interface with a reviewed gateway, the same traffic sourced from that
 *   interface's address routed to its gateway (multi-WAN: replies and own traffic leave on the matching uplink).
 *
 * Every line is one native rule (no lists PF would expand), so the canonical readback keeps its line count. Generations
 * confirmed before this owner existed have no journal key and re-render unchanged.
 */
final readonly class HostDefaults {
	private const string NAME = '/\A[a-z][a-z0-9_.]{0,14}\z/';

	/** @param
	 * array{apipa:bool,ipv6:bool,routes:list<array{device:string,gateway:string,family:string}>,antispoof:list<string>,bypass:list<array{device:string,network:string,family:string}>,bogons:list<string>}
	 * $input */
	private function __construct(public array $input) {}

	/** @param ?callable(): bool $vhidLive whether the running system has a CARP VHID configured */
	public static function fromDocument(DOMDocument $doc, ?callable $vhidLive = null): self {
		$path = new DOMXPath($doc);
		$ipv6 = Ipv6Blocking::fromDocument($doc) === null;
		$routes = [];
		try {
			foreach (IngressLinks::editContext($doc) as $link) {
				foreach (['inet', 'inet6'] as $family) {
					$gateway = $link[$family] ?? null;
					if (is_string($gateway) && $gateway !== '' && ($family === 'inet' || $ipv6) && !str_contains($gateway, '%')) {
						$routes[] = ['device' => $link['device'], 'gateway' => $gateway, 'family' => $family];
					}
				}
			}
		} catch (Throwable) {
			// An interface that does not compile yet gets no routed self rule; the plain self pass still applies.
			$routes = [];
		}
		$antispoof = [];
		try {
			foreach (InterfaceBinding::selectableBindings($doc) as $binding) {
				if (trim($binding->field('ipaddr') ?? '') !== '' && !in_array($binding->device, $antispoof, true)) {
					$antispoof[] = $binding->device;
				}
			}
		} catch (Throwable) {
			$antispoof = [];
		}
		$bypass = [];
		if ($path->query('/*/filter/bypassstaticroutes')->length > 0) {
			try {
				foreach (StaticRouting::approved($doc) as $route) {
					$family = str_contains($route['destination'], ':') ? 'inet6' : 'inet';
					if ($family === 'inet' || $ipv6) {
						// The canonical selector (a host route is its address, as PF prints it).
						$bypass[] = ['device' => $route['device'], 'network' => IpLiteral::parse($route['destination'])?->selector() ?? $route['destination'], 'family' => $family];
					}
				}
			} catch (Throwable) {
				// Routes that do not resolve against the interfaces are not routed either; nothing to bypass.
				$bypass = [];
			}
		}
		$input = ['apipa' => $path->query('/*/system/no_apipa_block')->length === 0, 'ipv6' => $ipv6, 'routes' => $routes,
			'antispoof' => $antispoof, 'bypass' => $bypass, 'bogons' => BogonTables::devices($doc)];
		// Only present when something is served, as for DHCPv6.
		$servers = self::dhcp4Servers($doc);
		if ($servers !== []) {
			$input['dhcp4'] = $servers;
		}
		$served = $ipv6 ? self::dhcp6Devices($doc) : [];
		// Only present when something is served, so generations without DHCPv6 keep their journal form.
		if ($served !== []) {
			$input['dhcp6'] = $served;
		}
		try {
			$icmp6 = $ipv6 && Ipv6Router::wanted($doc);
		} catch (Throwable) {
			$icmp6 = false;
		}
		if ($icmp6) {
			$input['icmp6'] = true;
		}
		// Only present with a CARP virtual IP, so other generations keep their journal form. A VHID that is still
		// configured keeps it after its address left the saved list: without the pass both nodes become master.
		if ($path->query('/*/virtualip/vip[mode="carp"]')->length > 0 || ($vhidLive ?? (new CarpStatus())->configured(...))()) {
			$input['carp'] = true;
		}
		// VXLAN "Firewall Rule": the outer traffic of those tunnels.
		try {
			$vxlan = \FreeSense\Network\Devices\VxlanKind::permits($doc);
		} catch (Throwable) {
			$vxlan = [];
		}
		if ($vxlan !== []) {
			$input['vxlan'] = $vxlan;
		}
		// The pinned System Logs switches `nologbogons` and `nologlinklocal4`; only present when a log is turned off.
		$quiet = array_keys(array_filter(['bogons' => $path->query('/*/syslog/nologbogons')->length > 0,
			'linklocal4' => $path->query('/*/syslog/nologlinklocal4')->length > 0]));
		if ($quiet !== []) {
			$input['quiet'] = $quiet;
		}
		return self::fromInput($input);
	}

	/** @return list<array{device:string,address:string}> internal interfaces with an enabled DHCPv4 server */
	private static function dhcp4Servers(DOMDocument $doc): array {
		$servers = [];
		try {
			$settings = ScopeSettings::all($doc);
			foreach (ServerInterfaces::offered($doc) as $role => $facts) {
				if (($settings[$role] ?? null)?->enabled) {
					$servers[] = ['device' => $facts['device'], 'address' => $facts['address']];
				}
			}
		} catch (Throwable) {
			// Settings that do not resolve against the interfaces serve nothing.
			return [];
		}
		return $servers;
	}

	/** @return list<string> devices with an enabled DHCPv6 server or DHCPv6 relay */
	private static function dhcp6Devices(DOMDocument $doc): array {
		$devices = [];
		try {
			$relay = RelaySettings::read($doc, 6);
			$roles = [...Dhcp6Settings::enabledRoles($doc), ...($relay['enabled'] ? $relay['interfaces'] : [])];
			foreach (array_unique($roles) as $role) {
				$devices[] = InterfaceBinding::forRole($doc, $role)->device;
			}
		} catch (Throwable) {
			// Settings that do not resolve against the interfaces serve nothing.
			return [];
		}
		return array_values(array_unique($devices));
	}

	public static function fromInput(mixed $input): self {
		$keys = ['apipa', 'ipv6', 'routes', 'antispoof', 'bypass', 'bogons'];
		$optional = ['dhcp4', 'dhcp6', 'icmp6', 'carp', 'vxlan', 'quiet'];
		foreach (is_array($input) && array_key_exists('dhcp4', $input) ? (array)$input['dhcp4'] : [] as $server) {
			if (!is_array($server) || array_keys($server) !== ['device', 'address'] || !is_string($server['device'])
				|| !InterfaceBinding::validDevice($server['device']) || preg_match(self::NAME, $server['device']) !== 1
				|| !is_string($server['address']) || filter_var($server['address'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
				throw new InvalidArgumentException('Invalid DHCP server permit.');
			}
		}
		foreach (is_array($input) && array_key_exists('vxlan', $input) ? (array)$input['vxlan'] : [] as $permit) {
			if (!is_array($permit) || array_keys($permit) !== ['device', 'family', 'from', 'to', 'port'] || !is_string($permit['device'])
				|| !InterfaceBinding::validDevice($permit['device']) || preg_match(self::NAME, $permit['device']) !== 1
				|| !in_array($permit['family'], ['inet', 'inet6'], true) || !is_int($permit['port']) || $permit['port'] < 1 || $permit['port'] > 65535
				|| ($permit['from'] !== 'any' && filter_var($permit['from'], FILTER_VALIDATE_IP) === false)
				|| ($permit['to'] !== "({$permit['device']})" && filter_var($permit['to'], FILTER_VALIDATE_IP) === false)) {
				throw new InvalidArgumentException('Invalid VXLAN permit.');
			}
		}
		if (is_array($input) && array_key_exists('quiet', $input) && (!is_array($input['quiet']) || !array_is_list($input['quiet'])
			|| !in_array($input['quiet'], [['bogons'], ['linklocal4'], ['bogons', 'linklocal4']], true))) {
			throw new InvalidArgumentException('Invalid quiet default rules.');
		}
		if (!is_array($input) || array_slice(array_keys($input), 0, count($keys)) !== $keys
			|| array_slice(array_keys($input), count($keys)) !== array_values(array_intersect($optional, array_keys($input)))
			|| (array_key_exists('carp', $input) && $input['carp'] !== true)
			|| (array_key_exists('icmp6', $input) && $input['icmp6'] !== true) || !is_bool($input['apipa']) || !is_bool($input['ipv6'])
			|| !is_array($input['routes']) || !array_is_list($input['routes']) || count($input['routes']) > 64
			|| !is_array($input['antispoof']) || !array_is_list($input['antispoof']) || count($input['antispoof']) > 64
			|| !is_array($input['bypass']) || !array_is_list($input['bypass']) || count($input['bypass']) > 256
			|| !is_array($input['bogons']) || !array_is_list($input['bogons']) || count($input['bogons']) > 64
			|| (array_key_exists('dhcp4', $input) && (!is_array($input['dhcp4']) || !array_is_list($input['dhcp4']) || $input['dhcp4'] === []
				|| count($input['dhcp4']) > 64))
			|| (array_key_exists('dhcp6', $input) && (!is_array($input['dhcp6']) || !array_is_list($input['dhcp6']) || $input['dhcp6'] === [] || count($input['dhcp6']) > 64))) {
			throw new InvalidArgumentException('Invalid automatic host rules.');
		}
		foreach ([...$input['antispoof'], ...$input['bogons'], ...($input['dhcp6'] ?? [])] as $device) {
			if (!is_string($device) || !InterfaceBinding::validDevice($device) || preg_match(self::NAME, $device) !== 1) {
				throw new InvalidArgumentException('Invalid anti-spoofing interface.');
			}
		}
		foreach ($input['bypass'] as $route) {
			$network = is_array($route) && is_string($route['network'] ?? null) ? IpLiteral::parse($route['network']) : null;
			if (!is_array($route) || array_keys($route) !== ['device', 'network', 'family'] || !is_string($route['device'])
				|| !InterfaceBinding::validDevice($route['device']) || preg_match(self::NAME, $route['device']) !== 1
				|| !in_array($route['family'], ['inet', 'inet6'], true) || $network === null || $network->selector() !== $route['network']
				|| ($route['family'] === 'inet6') !== str_contains($route['network'], ':')) {
				throw new InvalidArgumentException('Invalid static route bypass.');
			}
		}
		foreach ($input['routes'] as $route) {
			if (!is_array($route) || array_keys($route) !== ['device', 'gateway', 'family'] || !is_string($route['device'])
				|| !InterfaceBinding::validDevice($route['device']) || preg_match(self::NAME, $route['device']) !== 1
				|| !in_array($route['family'], ['inet', 'inet6'], true) || !is_string($route['gateway'])
				|| filter_var($route['gateway'], FILTER_VALIDATE_IP, $route['family'] === 'inet' ? FILTER_FLAG_IPV4 : FILTER_FLAG_IPV6) === false) {
				throw new InvalidArgumentException('Invalid automatic host route.');
			}
		}
		return new self($input);
	}

	/** The same approved rules plus the CARP operation pair, in the optional key order generations are journaled with. */
	public function withCarp(): self {
		if ($this->input['carp'] ?? false) return $this;
		$input = $this->input;
		$vxlan = $input['vxlan'] ?? null;
		unset($input['vxlan']);
		$input['carp'] = true;
		if ($vxlan !== null) $input['vxlan'] = $vxlan;
		return self::fromInput($input);
	}

	/** The quick blocks that follow the loopback pass. */
	public function blocks(DefaultRuleLogging $logging): string {
		$log = $logging->block ? ' log' : '';
		// The pinned log switches decide these two groups alone: logged unless System Logs > Settings turned them off.
		$quiet = $this->input['quiet'] ?? [];
		$linkLog = in_array('linklocal4', $quiet, true) ? '' : ' log';
		$bogonLog = in_array('bogons', $quiet, true) ? '' : ' log';
		$lines = [];
		if ($this->input['apipa']) {
			$lines[] = "block drop in$linkLog quick inet from 169.254.0.0/16 to any label \"fs:linklocal4\"";
			$lines[] = "block drop in$linkLog quick inet from any to 169.254.0.0/16 label \"fs:linklocal4\"";
		}
		foreach ($this->input['ipv6'] ? ['inet', 'inet6'] : ['inet'] as $family) {
			foreach (['tcp', 'udp'] as $protocol) {
				$lines[] = "block drop$log quick $family proto $protocol from any port = 0 to any label \"fs:port0\"";
				$lines[] = "block drop$log quick $family proto $protocol from any to any port = 0 label \"fs:port0\"";
			}
		}
		foreach ($this->input['bogons'] as $device) {
			$lines[] = "block drop in$bogonLog quick on $device inet from <" . BogonTables::TABLE4 . "> to any label \"fs:bogons\"";
			if ($this->input['ipv6']) {
				$lines[] = "block drop in$bogonLog quick on $device inet6 from <" . BogonTables::TABLE6 . "> to any label \"fs:bogons\"";
			}
		}
		foreach ($this->input['antispoof'] as $device) {
			$lines[] = "block drop in$log on ! $device inet from ($device:network) to any label \"fs:antispoof\"";
			$lines[] = "block drop in$log inet from ($device) to any label \"fs:antispoof\"";
			if ($this->input['ipv6']) {
				$lines[] = "block drop in$log on $device inet6 from ($device) to any label \"fs:antispoof\"";
			}
		}
		$pass = $logging->passModifier();
		// 1.2 "CARP operation": never accept our own advertisements back, and pass the peer's without state.
		if ($this->input['carp'] ?? false) {
			$lines[] = "block drop in$log quick proto carp from (self) to any label \"fs:carp\"";
			$lines[] = "pass$pass quick proto carp all no state label \"fs:carp\"";
		}
		foreach ($this->input['vxlan'] ?? [] as $permit) {
			$lines[] = "pass in$pass quick on {$permit['device']} {$permit['family']} proto udp from {$permit['from']} to {$permit['to']} port = {$permit['port']} keep state label \"fs:vxlan\"";
		}
		if ($this->input['icmp6'] ?? false) {
			foreach (['unreach', 'toobig', 'neighbrsol', 'neighbradv'] as $type) {
				$lines[] = "pass$pass quick inet6 proto ipv6-icmp from any to any icmp6-type $type keep state label \"fs:icmp6\"";
			}
		}
		foreach ($this->input['dhcp4'] ?? [] as ['device' => $device, 'address' => $address]) {
			foreach (["in$pass quick on $device inet proto udp from any port = 68 to 255.255.255.255 port = 67",
				"in$pass quick on $device inet proto udp from any port = 68 to $address port = 67",
				"out$pass quick on $device inet proto udp from $address port = 67 to any port = 68"] as $rule) {
				$lines[] = "pass $rule label \"fs:dhcp\"";
			}
		}
		foreach ($this->input['dhcp6'] ?? [] as $device) {
			foreach (['to fe80::/10 port = 546', 'to ff02::/16 port = 546', 'to ff02::/16 port = 547'] as $to) {
				$lines[] = "pass$pass quick on $device inet6 proto udp from fe80::/10 $to label \"fs:dhcpv6\"";
			}
			$lines[] = "pass$pass quick on $device inet6 proto udp from ff02::/16 to fe80::/10 port = 547 label \"fs:dhcpv6\"";
		}
		foreach ($this->input['bypass'] as ['device' => $device, 'network' => $network, 'family' => $family]) {
			foreach (["from ($device:network) to $network", "from $network to ($device:network)"] as $direction) {
				$lines[] = "pass$pass quick on $device $family proto tcp $direction flags any keep state (sloppy) label \"fs:staticroutes\"";
				$lines[] = "pass$pass quick on $device $family $direction keep state (sloppy) label \"fs:staticroutes\"";
			}
		}
		return implode("\n", $lines) . "\n";
	}

	/** The non-quick passes for the firewall host's own traffic. They precede the user rules (1.2 order), which override them. */
	public function passes(DefaultRuleLogging $logging): string {
		$log = $logging->passModifier();
		$lines = [];
		foreach ($this->input['ipv6'] ? ['inet', 'inet6'] : ['inet'] as $family) {
			$lines[] = "pass out$log $family from (self) to any keep state allow-opts label \"fs:self-out\"";
		}
		foreach ($this->input['routes'] as ['device' => $device, 'gateway' => $gateway, 'family' => $family]) {
			$lines[] = "pass out$log route-to ($device $gateway) $family from ($device) to !($device:network) keep state allow-opts label \"fs:self-route\"";
		}
		return implode("\n", $lines) . "\n";
	}

	/** @return list<string> the bogon tables these rules reference (loaded by BogonTables after an activation) */
	public function bogonTables(): array {
		return $this->input['bogons'] === [] ? [] : ($this->input['ipv6'] ? [BogonTables::TABLE4, BogonTables::TABLE6] : [BogonTables::TABLE4]);
	}

	/** The policy text with the quick blocks right after the loopback pass. */
	public function insertInto(string $filter, DefaultRuleLogging $logging): string {
		$marker = PolicyPreview::LOOPBACK . "\n";
		$at = strpos($filter, $marker);
		if ($at === false) throw new InvalidArgumentException('The policy lacks the loopback pass that the automatic blocks follow.');
		$at += strlen($marker);
		return substr($filter, 0, $at) . $this->blocks($logging) . substr($filter, $at);
	}
}
