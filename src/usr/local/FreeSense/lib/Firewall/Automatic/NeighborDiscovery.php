<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Automatic;

use DOMDocument;
use FreeSense\Network\Dhcp6\Dhcp6ClientSettings;
use FreeSense\Network\Interfaces\ApplianceTopology;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\StaticIpv6;
use FreeSense\Network\Interfaces\StfTunnel;
use InvalidArgumentException;

/**
 * Bound ICMPv6 Neighbor Solicitation and Advertisement to the explicitly managed links. With static IPv6 routing each link
 * is its static /64. With DHCPv6 or SLAAC interfaces (and the LAN that may track one) the networks are learned at run time:
 * the link is `dynamic` and PF matches the interface's current network, `(<device>:network)`. The dynamic form also carries,
 * for every DHCPv6/SLAAC interface (WAN and OPT, as 1.2 filter.inc did per interface), the pinned DHCPv6 client permits
 * ("allow dhcpv6 client in/out", with the 1.2 VLAN priority) and that link's router solicitation and advertisement.
 */
final readonly class NeighborDiscovery {
	public const string DYNAMIC = 'dynamic';
	public const int MAX_CLIENTS = 32;

	/**
	 * @param list<array{device:string,prio:?int}> $clients the DHCPv6/SLAAC client links of the dynamic form
	 * @param list<array{device:string,type:string,relay:?string}> $tunnels the 6rd/6to4 interfaces (proto 41 permits on the parent)
	 */
	private function __construct(public ?string $lanDevice, private string $lanNetwork,
		public string $wanDevice, private string $wanNetwork, private array $clients = [], private array $tunnels = []) {}

	public static function fromDocument(DOMDocument $doc): ?self {
		$settings = StaticIpv6::fromDocument($doc);
		if ($settings !== null) {
			return new self($settings->lanDevice, StaticIpv6::network($settings->lan), $settings->wanDevice, StaticIpv6::network($settings->wan));
		}
		$clients = [];
		foreach (Dhcp6ClientSettings::fromDocument($doc) as $client) {
			$clients[] = ['device' => $client->device, 'prio' => $client->vlanPriorityNumber()];
		}
		$tunnels = [];
		foreach (StfTunnel::fromDocument($doc) as $tunnel) {
			$relay = $tunnel['type'] === '6rd' && filter_var($tunnel['relay'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false ? $tunnel['relay'] : null;
			if ($tunnel['type'] === '6to4' || $relay !== null) {
				$tunnels[] = ['device' => $tunnel['device'], 'type' => $tunnel['type'], 'relay' => $relay];
			}
		}
		if ($clients === [] && $tunnels === []) {
			return null;
		}
		if (ApplianceTopology::of($doc)->single) {
			// One interface: the client links only, no LAN to discover neighbours on.
			try {
				$wan = InterfaceBinding::forRole($doc, 'wan')->device;
			} catch (InvalidArgumentException) {
				return null;
			}
			return new self(null, self::DYNAMIC, $wan, self::DYNAMIC, $clients, $tunnels);
		}
		try {
			$lan = InterfaceBinding::forRole($doc, 'lan')->device;
			$wan = InterfaceBinding::forRole($doc, 'wan')->device;
		} catch (InvalidArgumentException) {
			return null;
		}
		if ($lan === $wan || in_array($lan, array_column($clients, 'device'), true)) {
			return null;
		}
		return new self($lan, self::DYNAMIC, $wan, self::DYNAMIC, $clients, $tunnels);
	}

	public function dynamic(): bool {
		return $this->wanNetwork === self::DYNAMIC;
	}

	/** @return list<string> the DHCPv6/SLAAC client devices of the dynamic form */
	public function clientDevices(): array {
		return array_column($this->clients, 'device');
	}

	public static function fromInput(mixed $input): self {
		$clients = is_array($input) && array_key_exists('clients', $input) ? $input['clients'] : null;
		$tunnels = is_array($input) && array_key_exists('tunnels', $input) ? $input['tunnels'] : [];
		if (is_array($input)) {
			unset($input['clients'], $input['tunnels']);
		}
		if (!is_array($input) || count($input) !== 2 || !array_key_exists('lan', $input) || !isset($input['wan'])) {
			throw new InvalidArgumentException('Invalid IPv6 discovery policy.');
		}
		if ($input['lan'] === null) {
			$link = $input['wan'];
			if (!is_array($link) || !is_string($link['device'] ?? null) || !InterfaceBinding::validDevice($link['device'])
				|| ($link['network'] ?? null) !== self::DYNAMIC || count($link) !== 2 || $clients === null
				|| !self::validClients($clients, null, $tunnels !== []) || !self::validTunnels($tunnels)) {
				throw new InvalidArgumentException('Invalid IPv6 discovery policy.');
			}
			return new self(null, self::DYNAMIC, $link['device'], self::DYNAMIC, $clients, $tunnels);
		}
		foreach ($input as $link) {
			if (!is_array($link) || count($link) !== 2 || !is_string($link['device'] ?? null)
				|| !InterfaceBinding::validDevice($link['device']) || !is_string($link['network'] ?? null)
				|| ($link['network'] !== self::DYNAMIC && StaticIpv6::network(explode('/', $link['network'], 2)[0]) !== $link['network'])) {
				throw new InvalidArgumentException('Invalid IPv6 discovery link.');
			}
		}
		$dynamic = $input['wan']['network'] === self::DYNAMIC;
		if ($input['lan']['device'] === $input['wan']['device'] || ($input['lan']['network'] === self::DYNAMIC) !== $dynamic
			|| (!$dynamic && $input['lan']['network'] === $input['wan']['network'])) {
			throw new InvalidArgumentException('IPv6 discovery requires distinct LAN and WAN links.');
		}
		if ($dynamic !== ($clients !== null) || ($clients !== null && !self::validClients($clients, $input['lan']['device'], $tunnels !== []))
			|| !self::validTunnels($tunnels) || (!$dynamic && $tunnels !== [])) {
			throw new InvalidArgumentException('Invalid DHCPv6 client permit.');
		}
		return new self($input['lan']['device'], $input['lan']['network'], $input['wan']['device'], $input['wan']['network'], $clients ?? [], $tunnels);
	}

	private static function validTunnels(mixed $tunnels): bool {
		if (!is_array($tunnels) || !array_is_list($tunnels) || count($tunnels) > self::MAX_CLIENTS) {
			return false;
		}
		foreach ($tunnels as $tunnel) {
			if (!is_array($tunnel) || array_keys($tunnel) !== ['device', 'type', 'relay'] || !is_string($tunnel['device'])
				|| !InterfaceBinding::validDevice($tunnel['device']) || !in_array($tunnel['type'], ['6rd', '6to4'], true)
				|| ($tunnel['type'] === '6rd') !== is_string($tunnel['relay'])
				|| ($tunnel['relay'] !== null && filter_var($tunnel['relay'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false)) {
				return false;
			}
		}
		return true;
	}

	private static function validClients(mixed $clients, ?string $lan, bool $tunnels = false): bool {
		if (!is_array($clients) || !array_is_list($clients) || ($clients === [] && !$tunnels) || count($clients) > self::MAX_CLIENTS) {
			return false;
		}
		$seen = [];
		foreach ($clients as $client) {
			if (!is_array($client) || array_keys($client) !== ['device', 'prio'] || !is_string($client['device'])
				|| !InterfaceBinding::validDevice($client['device']) || $client['device'] === $lan || isset($seen[$client['device']])
				|| !($client['prio'] === null || (is_int($client['prio']) && $client['prio'] >= 0 && $client['prio'] <= 7))) {
				return false;
			}
			$seen[$client['device']] = true;
		}
		return true;
	}

	public function input(): array {
		$input = ['lan' => $this->lanDevice === null ? null : ['device' => $this->lanDevice, 'network' => $this->lanNetwork],
			'wan' => ['device' => $this->wanDevice, 'network' => $this->wanNetwork]];
		if (!$this->dynamic()) {
			return $input;
		}
		return $input + ['clients' => $this->clients] + ($this->tunnels === [] ? [] : ['tunnels' => $this->tunnels]);
	}

	public function render(DefaultRuleLogging $logging = new DefaultRuleLogging()): string {
		$log = $logging->passModifier();
		$links = ($this->lanDevice === null ? [] : ['lan' => [$this->lanDevice, $this->lanNetwork]])
			+ ['wan' => [$this->wanDevice, $this->wanNetwork]];
		foreach ($this->clients as $client) {
			if (!in_array($client['device'], [$this->lanDevice, $this->wanDevice], true)) {
				$links[] = [$client['device'], self::DYNAMIC];
			}
		}
		$lines = [];
		foreach ($links as [$device, $network]) {
			$onLink = ['fe80::/10', $network === self::DYNAMIC ? "($device:network)" : $network];
			$self = "($device)";
			$solicited = 'ff02::1:ff00:0/104';
			// DAD uses an unspecified source. Advertisements only use a unicast source.
			$directions = [
				['in', 'neighbrsol', ['::', ...$onLink], [$self, $solicited]],
				['in', 'neighbradv', $onLink, [$self, 'ff02::1']],
				['out', 'neighbrsol', ['::', $self], [...$onLink, $solicited]],
				['out', 'neighbradv', [$self], [...$onLink, 'ff02::1']],
			];
			foreach ($directions as [$direction, $type, $sources, $destinations]) {
				foreach ($sources as $source) {
					foreach ($destinations as $destination) {
						$lines[] = "pass $direction$log quick on $device inet6 proto ipv6-icmp from $source to $destination icmp6-type $type no state";
					}
				}
			}
		}
		foreach ($this->clients as $client) {
			$on = $client['device'];
			$prio = $client['prio'] === null ? '' : ' set prio ' . $client['prio'];
			// The client solicits routers and learns its default route and prefixes from the upstream advertisements.
			foreach (['::', 'fe80::/10'] as $source) {
				$lines[] = "pass out$log quick on $on inet6 proto ipv6-icmp from $source to ff02::2 icmp6-type routersol no state";
			}
			foreach (['ff02::1', "($on)"] as $destination) {
				$lines[] = "pass in$log quick on $on inet6 proto ipv6-icmp from fe80::/10 to $destination icmp6-type routeradv no state";
			}
			// The pinned DHCPv6 client permits (they precede the reserved-network blocks, upstream issue 3395).
			$lines[] = "pass in$log quick on $on inet6 proto udp from fe80::/10 port 546 to fe80::/10 port 546";
			$lines[] = "pass in$log quick on $on inet6 proto udp from any port 547 to any port 546";
			$lines[] = "pass out$log quick on $on inet6 proto udp from any port 546 to any port 547$prio";
		}
		foreach ($this->tunnels as $tunnel) {
			// The pinned 6rd/6to4 permits: IPv6 in IPv4 (protocol 41) with the border relay, or for 6to4 with any relay.
			$on = $tunnel['device'];
			if ($tunnel['type'] === '6rd') {
				$lines[] = "pass in$log quick on $on inet proto ipv6 from {$tunnel['relay']} to ($on)";
				$lines[] = "pass out$log quick on $on inet proto ipv6 from ($on) to {$tunnel['relay']}";
			} else {
				$lines[] = "pass in$log quick on $on inet proto ipv6 from any to ($on)";
				$lines[] = "pass out$log quick on $on inet proto ipv6 from ($on) to any";
			}
		}
		return implode("\n", $lines) . "\n";
	}
}
