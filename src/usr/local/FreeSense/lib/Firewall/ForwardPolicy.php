<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use FreeSense\Firewall\Aliases\ForwardAliases;
use FreeSense\Firewall\Aliases\HostnameAliases;
use FreeSense\Firewall\Aliases\PortRange;
use FreeSense\Firewall\Automatic\NeighborDiscovery;
use FreeSense\Firewall\Nat\NatSelector;
use FreeSense\Firewall\Nat\OutboundNat;
use FreeSense\Firewall\Nat\PortForward;
use FreeSense\Firewall\Nat\PortForwards;
use FreeSense\Firewall\Nat\ReflectionProxyListener;
use DOMDocument;
use DomainException;
use FreeSense\Firewall\PfOptions\NatReflection;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Network\VirtualIp\VirtualIpReceipt;
use FreeSense\Network\Interfaces\WanAddress;
use InvalidArgumentException;

/** The redirect and both filter legs belong to the same immutable mapping. */
final readonly class ForwardPolicy {
	public const string PROXY_TAG = 'FS_PFREFLECT';
	/** NAT + Proxy relays listen on these loopback ports (1.2). */
	public const int PROXY_FIRST = 19000;
	public const int PROXY_LAST = 19990;
	private const int PROXY_MAX_RANGE = 500;
	private const array INPUT = ['lan_device', 'lan_cidr', 'wan_device', 'wan_cidr', 'lan_cidr6', 'entries', 'aliases', 'public_vips', 'devices', 'internal'];

	public string $redirects;
	public string $passes;
	public ForwardAliases $selectors;
	private array $gates;
	/** @var list<array{id:string,choice:?string,family:string,source:string,public:string,inside:?string,protocol:string,
	 * host:?string,relay:?string,ports:?array{int,int},target:?array{int,int}}> */
	private array $mirrors;

	private function __construct(public array $input) {
		$this->selectors = ForwardAliases::fromInput($input['aliases'] ?? [], $input['entries']);
		$wan = $input['wan_device'];
		$primary = isset($input['wan_cidr']) ? explode('/', $input['wan_cidr'], 2)[0] : null;
		$binding = implode('|', [$input['lan_device'], $input['lan_cidr'], $wan, $input['wan_cidr'] ?? '']);
		$redirects = '';
		$gates = [];
		$mirrors = [];
		$device = fn(string $role): string => $this->device($role);
		foreach ($input['entries'] as $fields) {
			$row = PortForward::fromFields($fields);
			$family = $row->family;
			$on = $row->interface === null ? $wan : $this->device($row->interface);
			$operand = fn(string $value): string => NatSelector::parse($value, $family, 'forwards')->operand($this->selectors->tables, $device);
			// A dynamic or additional interface: PF follows its first address, `wanip` of 1.2. So does IPv6, whose prefix may change.
			$public = $row->publicVip !== null ? $input['public_vips'][$row->publicVip]
				: ($row->destination !== null ? $operand($row->destination)
				: ($row->interface === null && $primary !== null && $family === NatSelector::INET ? $primary : "($on:0)"));
			$to = ($row->destinationNot ? '! ' : '') . $public;
			$identity = "$binding|$row->id" . ($row->publicVip === null ? '' : "|$row->publicVip|$public");
			$tag = 'FS_WAN_RDR_' . substr(hash('sha256', $identity), 0, 20);
			$source = ($row->sourceNot ? '! ' : '') . $operand($row->sourceAddress());
			// Only traffic to the interface's own address, an alias address or a named destination is reflected.
			$reflected = $row->interface === null && !$row->destinationNot && $row->destination !== 'any';
			$target = $row->target === null ? null : (str_starts_with($row->target, '@')
				? $this->selectors->tables->operand($row->target) : $operand($row->target));
			$pool = $row->target !== null && str_starts_with($row->target, '@') ? ' round-robin' : '';
			foreach ($row->protocols() as $protocol) {
				$sourceRanges = $row->hasPorts() ? $this->selectors->sourcePorts($row, $protocol) : [[null, null]];
				foreach ($sourceRanges as [$sourceFirst, $sourceLast]) {
					$ports = $row->hasSourcePorts() ? PortRange::renderBounds($sourceFirst, $sourceLast) : '';
					$match = $protocol === 'any' ? '' : " proto $protocol";
					$selector = "$family$match from $source$ports to";
					foreach ($this->selectors->publicPorts($row, $protocol) as [$first, $last]) {
						$outside = $first === null ? '' : PortRange::renderBounds($first, $last);
						$mirror = ['id' => $row->id, 'choice' => $row->reflection, 'family' => $family, 'source' => $selector, 'public' => "$to$outside",
							'inside' => null, 'protocol' => $protocol, 'host' => null, 'relay' => null,
							'ports' => $first === null ? null : [$first, $last], 'target' => null];
						if ($row->noRedirect) {
							$redirects .= "no rdr on $on $selector $to$outside\n";
							if ($reflected) $mirrors[] = $mirror;
							continue;
						}
						$range = $first === null ? null : $row->targetRange($first, $last, $this->selectors->targetPort($row, $protocol));
						$inside = $target . ($range === null ? '' : PortRange::renderBounds($range[0], $range[1]));
						if ($row->permits()) {
							$redirects .= "rdr on $on $selector $to$outside tag $tag -> $inside$pool\n";
							$gates[$tag]["$selector $inside"] = true;
						} else {
							$redirects .= "rdr on $on $selector $to$outside -> $inside$pool\n";
						}
						if ($reflected) {
							$mirrors[] = ['inside' => $inside . $pool, 'host' => $target, 'relay' => $this->relayHost($row), 'target' => $range] + $mirror;
						}
					}
				}
			}
		}
		$this->redirects = $redirects;
		$this->gates = $gates;
		$this->mirrors = $mirrors;
		$this->passes = $this->filterPasses();
	}

	/** The one server NAT + Proxy can relay to: the literal IPv4 target or the first address of a host alias. */
	private function relayHost(PortForward $row): ?string {
		if ($row->family !== NatSelector::INET || $row->target === null) {
			return null;
		}
		$hosts = str_starts_with($row->target, '@') ? $this->selectors->input['addresses'][substr($row->target, 1)] ?? [] : [$row->target];
		return array_find($hosts, static function (string $host): bool {
			$ip = IpLiteral::parse($host);
			return $ip?->version() === 4 && $ip->prefix === null;
		});
	}

	private function device(string $role): string {
		return match ($role) {
			'lan' => $this->input['lan_device'], 'wan' => $this->input['wan_device'],
			default => $this->input['devices'][$role] ?? throw new InvalidArgumentException('A port forward names an interface that is not bound.'),
		};
	}

	/** @return list<array{string,string}> [device, source network] reflection answers on for one family */
	private function reflectionLinks(string $family): array {
		$links = $family === NatSelector::INET ? [[$this->input['lan_device'], LanAddress::network($this->input['lan_cidr'])]] : [];
		foreach ($this->input['internal'] ?? [] as [$device, $network, $ipv6]) {
			if ($family === NatSelector::INET && $network !== '') {
				$links[] = [$device, $network];
			} elseif ($family === NatSelector::INET6 && $ipv6) {
				$links[] = [$device, "($device:network)"];
			}
		}
		return $links;
	}

	/** The mode of one mirror: the choice of the forward wins over the system default. IPv6 has no proxy (1.2). */
	private static function mode(array $mirror, NatReflection $reflection): ?string {
		$mode = $mirror['choice'] ?? $reflection->mode();
		return $mode === 'disable' || ($mode === 'proxy' && ($mirror['family'] === NatSelector::INET6
			|| !in_array($mirror['protocol'], ['tcp', 'udp'], true))) ? null : $mode;
	}

	/**
	 * NAT + Proxy: each reflected port gets a loopback port whose relay connects to the server.
	 * @return list<array{int,int,array}> [first loopback port, last, mirror]
	 */
	private function proxyPlan(NatReflection $reflection): array {
		$plan = $blocks = [];
		$next = self::PROXY_FIRST;
		foreach ($this->mirrors as $mirror) {
			if (self::mode($mirror, $reflection) !== 'proxy' || $mirror['relay'] === null) {
				continue;
			}
			[$first, $last] = $mirror['ports'];
			// TCP and UDP of one range share a block, as in 1.2.
			$key = "{$mirror['id']}|$first|$last";
			if (!isset($blocks[$key])) {
				if ($last - $first >= self::PROXY_MAX_RANGE || $next + $last - $first > self::PROXY_LAST) {
					continue;
				}
				$blocks[$key] = $next;
				$next += $last - $first + 1;
			}
			$plan[] = [$blocks[$key], $blocks[$key] + $last - $first, $mirror];
		}
		return $plan;
	}

	/** @return list<ReflectionProxyListener> */
	public function proxyListeners(NatReflection $reflection): array {
		$listeners = [];
		foreach ($this->proxyPlan($reflection) as [$loopback, $end, $mirror]) {
			[$first, $last] = $mirror['target'];
			for ($offset = 0; $offset <= $end - $loopback; $offset++) {
				$listeners[$mirror['protocol'] . ($loopback + $offset)] ??= new ReflectionProxyListener($loopback + $offset, $mirror['protocol'],
					$mirror['relay'], $first === $last ? $first : $first + $offset);
			}
		}
		return array_values($listeners);
	}

	/**
	 * Reflection: the same redirects for packets that internal hosts send to the public address, arriving on an internal device,
	 * and with the helper the outbound translation that sends the replies back through this firewall. Empty unless enabled.
	 */
	public function reflect(NatReflection $reflection): string {
		$rdr = '';
		$loops = $nat = [];
		foreach ($this->mirrors as $mirror) {
			if (self::mode($mirror, $reflection) === null || ($mirror['inside'] !== null && self::mode($mirror, $reflection) !== 'purenat')) {
				continue;
			}
			foreach ($this->reflectionLinks($mirror['family']) as [$device, $network]) {
				if ($mirror['inside'] === null) {
					$rdr .= "no rdr on $device {$mirror['source']} {$mirror['public']}\n";
					continue;
				}
				$rdr .= "rdr on $device {$mirror['source']} {$mirror['public']} -> {$mirror['inside']}\n";
				$host = $mirror['host'];
				// A firewall address as target needs no return translation.
				if (str_starts_with($host, '(')) {
					continue;
				}
				$ports = $mirror['target'] === null ? '' : PortRange::renderBounds($mirror['target'][0], $mirror['target'][1]);
				$match = $mirror['protocol'] === 'any' ? '' : " proto {$mirror['protocol']}";
				$back = $mirror['family'] === NatSelector::INET ? "($device)" : "($device:0)";
				$loops["no nat on $device {$mirror['family']} from ($device) to $network\n"] = true;
				$nat["nat on $device {$mirror['family']}$match from $network to $host$ports -> $back\n"] = true;
			}
		}
		foreach ($this->proxyPlan($reflection) as [$loopback, $end, $mirror]) {
			foreach ($this->reflectionLinks(NatSelector::INET) as [$device]) {
				$rdr .= "rdr on $device {$mirror['source']} {$mirror['public']} tag " . self::PROXY_TAG . ' -> 127.0.0.1'
					. PortRange::renderBounds($loopback, $end) . "\n";
			}
		}
		return $rdr . ($reflection->helper && $nat ? implode('', array_keys($loops)) . implode('', array_keys($nat)) : '');
	}

	/** The permits for the redirected connections to the loopback relays of NAT + Proxy. */
	public function reflectionPasses(NatReflection $reflection): string {
		$passes = '';
		foreach ($this->proxyPlan($reflection) as [$loopback, $end, $mirror]) {
			$from = substr($mirror['source'], 0, -3);
			foreach ($this->reflectionLinks(NatSelector::INET) as [$device]) {
				$passes .= "pass in quick on $device $from to 127.0.0.1" . PortRange::renderBounds($loopback, $end)
					. ' tagged ' . self::PROXY_TAG . " keep state\n";
			}
		}
		return $passes;
	}

	public function proofs(): array {
		return array_keys($this->gates);
	}

	/**
	 * The WAN arrival and LAN departure passes of each forward. They follow the interface rules, so a user rule decides first.
	 * With floating rules the departure passes are left to egressPasses(), which precedes those rules.
	 */
	public function filterPasses(?PacketTagPolicy $tags = null, bool $departure = true): string {
		$wan = $this->input['wan_device'];
		$passes = '';
		foreach ($this->gates as $proof => $selectors) {
			foreach ($selectors as $selector => $_) {
				if ($tags === null) {
					$passes .= "pass in quick on $wan $selector tagged $proof keep state (floating)\n";
					if ($departure) $passes .= $this->departure($selector, " tagged $proof", 'floating', true);
					continue;
				}
				foreach ($tags->permissions($proof) as $test) {
					$passes .= $tags->countLine("pass in quick on $wan $selector{$test['keep']} keep state (if-bound)") . "\n";
					if ($departure) $passes .= $tags->countLine(rtrim($this->departure($selector, $test['release'], 'if-bound', true))) . "\n";
				}
			}
		}
		return $passes;
	}

	/**
	 * The departure passes when floating rules exist: non-quick and ahead of them, so a floating block on the way out still
	 * decides, as it did against the 1.2 "let out anything" pass.
	 */
	public function egressPasses(?PacketTagPolicy $tags = null): string {
		$passes = '';
		foreach ($this->gates as $proof => $selectors) {
			foreach ($selectors as $selector => $_) {
				if ($tags === null) {
					$passes .= $this->departure($selector, " tagged $proof", 'floating', false);
					continue;
				}
				foreach ($tags->permissions($proof) as $test) {
					$passes .= $tags->countLine(rtrim($this->departure($selector, $test['release'], 'if-bound', false))) . "\n";
				}
			}
		}
		return $passes;
	}

	private function departure(string $selector, string $release, string $state, bool $quick): string {
		return 'pass out' . ($quick ? ' quick' : '') . " on {$this->input['lan_device']} $selector$release keep state ($state)\n";
	}

	public static function fromDocument(DOMDocument $doc): ?self {
		$input = PortForwards::active($doc);
		$sources = HostnameAliases::sources($input['aliases']['addresses'] ?? []);
		return self::fromPlan($input,$sources ? HostnameAliases::resolve($sources) : null);
	}

	/** Recheck reservations after substituting all shared address observations into the reviewed entries. */
	public static function fromPlan(?array $input, ?HostnameAliases $dns): ?self {
		if ($input === null) return null;
		$addresses = $input['aliases']['addresses'] ?? [];
		if ($dns === null || !array_intersect_key($addresses, $dns->tables)) return new self($input);
		$input['aliases']['addresses'] = $dns->bind($addresses);
		$policy = new self($input);
		$policy->selectors->checkReservations($input['entries']);
		return $policy;
	}

	private static function validInternal(mixed $links): bool {
		return is_array($links) && array_is_list($links) && $links !== [] && !array_any($links, static fn(mixed $link): bool => !is_array($link)
			|| array_keys($link) !== [0, 1, 2] || !is_string($link[0]) || !InterfaceBinding::validDevice($link[0]) || !is_string($link[1])
			|| ($link[1] !== '' && NatSelector::literal($link[1], NatSelector::INET) === null) || !is_bool($link[2]));
	}

	public static function fromInput(mixed $input): self {
		if (!is_array($input) || array_diff(array_keys($input), self::INPUT)
			|| (array_key_exists('devices', $input) && (!is_array($input['devices']) || !$input['devices']
				|| array_any($input['devices'], static fn(mixed $device): bool => !is_string($device) || !InterfaceBinding::validDevice($device))))
			|| (array_key_exists('internal', $input) && !self::validInternal($input['internal']))
			|| (array_key_exists('lan_cidr6', $input) && (!is_string($input['lan_cidr6']) || IpLiteral::parse($input['lan_cidr6'])?->version() !== 6))
			|| (array_key_exists('aliases', $input) && (!is_array($input['aliases']) || !$input['aliases'])) || !is_array($input['entries'] ?? null) || $input['entries'] === []) {
			throw new InvalidArgumentException('Expected nonempty port forwards.');
		}
		$links = [];
		$dynamic = !array_key_exists('wan_cidr', $input);
		foreach (['lan', 'wan'] as $role) {
			$name = $input[$role . '_device'] ?? null;
			$cidr = $input[$role . '_cidr'] ?? null;
			if ($role === 'wan' && $dynamic && is_string($name) && InterfaceBinding::validDevice($name)) {
				continue;
			}
			if (!is_string($name) || !InterfaceBinding::validDevice($name) || !is_string($cidr)) {
				throw new InvalidArgumentException('A port forward requires two static interface bindings.');
			}
			[$address, $prefix] = LanAddress::parse($cidr);
			if ($prefix === null) {
				throw new InvalidArgumentException('A port forward requires a static IPv4 prefix.');
			}
			$links[$role] = [$address, (int)$prefix];
		}
		if ($input['wan_device'] === $input['lan_device']) {
			throw new InvalidArgumentException('Port forwards require distinct LAN and WAN devices.');
		}
		[$public, $wanPrefix] = $links['wan'] ?? [null, null];
		[$inside, $lanPrefix] = $links['lan'];
		if ($public !== null) {
			WanAddress::checkOverlap($public, $wanPrefix, $inside, $lanPrefix);
		}
		$rows = PortForwards::validateRows($input['entries'], $input['lan_cidr'], $input['aliases'] ?? [], $input['lan_cidr6'] ?? null);
		if (in_array(false, array_column($rows, 'enabled'), true)) {
			throw new InvalidArgumentException('A confirmed port forward must be enabled.');
		}
		$names = array_unique(array_column($rows, 'public_vip'));
		$publicIps = $input['public_vips'] ?? [];
		if (!is_array($publicIps) || (array_key_exists('public_vips', $input) && !$publicIps)
			|| array_diff($names, array_keys($publicIps)) || array_diff(array_keys($publicIps), $names)
			|| count(array_unique($publicIps, SORT_REGULAR)) !== count($publicIps)) throw new InvalidArgumentException('Invalid confirmed WAN IP Alias references.');
		foreach ($publicIps as $address) {
			$ip = is_string($address) ? IpLiteral::parse($address) : null;
			if ($ip === null || ($ip->version() === 4 && ($dynamic || $address === $public
				|| !LanAddress::isHostOnNetwork($address, LanAddress::network($input['wan_cidr']))))) {
				throw new InvalidArgumentException('Invalid confirmed WAN IP Alias address.');
			}
		}
		$input['entries'] = $rows;
		return new self($input);
	}

	public function requirePolicyLinks(?string $lan, ?OutboundNat $nat, ?string $dhcp, ?NeighborDiscovery $nd): void {
		$wan = $this->input['wan_device'];
		if ($lan !== $this->input['lan_device'] || ($dhcp !== null && (isset($this->input['wan_cidr']) || $dhcp !== $wan))
			|| ($nd !== null && $nd->wanDevice !== $wan)
			|| ($nat !== null && ($nat->device !== $wan || $nat->network !== LanAddress::network($this->input['lan_cidr'])))) {
			throw new InvalidArgumentException('Port forwards must use the same static links as the firewall policy.');
		}
	}

	public function requireAssignments(InterfaceBinding $lan, InterfaceBinding $wan): void {
		foreach (['lan' => $lan, 'wan' => $wan] as $role => $binding) {
			if ($binding->device !== $this->input[$role . '_device']
				|| (isset($this->input[$role . '_cidr']) && implode('/', $binding->configuredStaticIpv4()) !== $this->input[$role . '_cidr'])) {
				throw new DomainException('The saved interfaces differ from the confirmed port forward bindings.');
			}
		}
	}

	public function requireDevices(array $devices): void {
		foreach (['lan', 'wan'] as $role) {
			if (!isset($this->input[$role . '_cidr'])) continue;
			[$address, $prefix] = explode('/', $this->input[$role . '_cidr'], 2);
			InterfaceBinding::requireStaticIpv4($devices, $this->input[$role . '_device'], $address, (int)$prefix);
		}
		if (isset($this->input['public_vips'])) {
			$owned = VirtualIpReceipt::installed()->owned($devices);
			$device = $this->input['wan_device'];
			foreach ($this->input['public_vips'] as $id => $address) {
				$link = $owned[$id] ?? null;
				$family = str_contains($address, ':') ? 'inet6' : 'inet';
				if (($link['address'] ?? null) !== $address || $link['role'] !== 'wan' || $link['device'] !== $device ||
					!array_any($devices[$device][$family] ?? [], static fn(array $entry): bool => VirtualIpReceipt::recognizes([$link], $device, $entry))) {
					throw new DomainException('Apply the reviewed WAN IP Alias before activating its port forward.');
				}
			}
		}
		$targets = [];
		foreach ($this->input['entries'] as $row) {
			if (!isset($row['filter']) && ($ip = IpLiteral::parse($row['target'])) !== null) {
				$targets[$ip->selector()] = true;
			}
		}
		foreach ($devices as $device) {
			foreach ([...($device['inet'] ?? []), ...($device['inet6'] ?? [])] as $entry) {
				$ip = IpLiteral::parse($entry['address'] ?? '');
				if ($ip !== null && isset($targets[$ip->selector()])) {
					throw new DomainException('A port forward target is assigned to the firewall itself.');
				}
			}
		}
	}
}
