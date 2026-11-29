<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use FreeSense\Firewall\Aliases\ForwardAliases;
use FreeSense\Firewall\Aliases\HostnameAliases;
use FreeSense\Firewall\Aliases\PortRange;
use FreeSense\Firewall\Automatic\NeighborDiscovery;
use FreeSense\Firewall\Nat\OutboundNat;
use FreeSense\Firewall\Nat\PortForward;
use FreeSense\Firewall\Nat\PortForwards;
use DOMDocument;
use DomainException;
use FreeSense\Firewall\PfOptions\NatReflection;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Network\VirtualIp\VirtualIpReceipt;
use FreeSense\Network\Interfaces\WanAddress;
use InvalidArgumentException;

/** The redirect and both filter legs belong to the same immutable mapping. */
final readonly class ForwardPolicy {
	public string $redirects;
	public string $passes;
	public ForwardAliases $selectors;
	private array $gates;
	/** @var list<array{string,string,string,string,string,string}> selector, public destination, redirect target, protocol, target host, target ports */
	private array $mirrors;

	private function __construct(public array $input) {
		$this->selectors = ForwardAliases::fromInput($input['aliases'] ?? [], $input['entries']);
		$lan = $input['lan_device'];
		$wan = $input['wan_device'];
		[$primary] = explode('/', $input['wan_cidr'], 2);
		$binding = implode('|', [$lan, $input['lan_cidr'], $wan, $input['wan_cidr']]);
		$redirects = '';
		$gates = [];
		$mirrors = [];
		foreach ($input['entries'] as $fields) {
			$row = PortForward::fromFields($fields);
			$public = $row->publicVip === null ? $primary : $input['public_vips'][$row->publicVip];
			$identity = "$binding|$row->id" . ($row->publicVip === null ? '' : "|$row->publicVip|$public");
			$tag = 'FS_WAN_RDR_' . substr(hash('sha256', $identity), 0, 20);
			$source = $this->selectors->tables->operand($row->sourceAddress());
			foreach ($row->protocols() as $protocol) {
				foreach ($this->selectors->sourcePorts($row, $protocol) as [$sourceFirst, $sourceLast]) {
					$ports = $row->hasSourcePorts() ? PortRange::renderBounds($sourceFirst, $sourceLast) : '';
					$selector = "inet proto $protocol from $source$ports to";
					foreach ($this->selectors->publicPorts($row, $protocol) as [$first, $last]) {
						$outside = PortRange::renderBounds($first, $last);
						[$targetFirst, $targetLast] = $row->targetRange($first, $last);
						$inside = $row->target . PortRange::renderBounds($targetFirst, $targetLast);
						$redirects .= "rdr on $wan $selector $public$outside tag $tag -> $inside\n";
						$gates[$tag]["$selector $inside"] = true;
						$mirrors[] = [$selector, "$public$outside", $inside, $protocol, $row->target, PortRange::renderBounds($targetFirst, $targetLast)];
					}
				}
			}
		}
		$this->redirects = $redirects;
		$this->gates = $gates;
		$this->mirrors = $mirrors;
		$this->passes = $this->filterPasses();
	}

	/**
	 * Pure NAT reflection: the same redirects for packets that LAN hosts send to the public address, arriving on the LAN device,
	 * and with the helper the outbound translation that sends the replies back through this firewall. Empty unless enabled.
	 */
	public function reflect(NatReflection $reflection): string {
		if (!$reflection->portForwards) {
			return '';
		}
		$lan = $this->input['lan_device'];
		$network = LanAddress::network($this->input['lan_cidr']);
		$rdr = '';
		$nat = [];
		foreach ($this->mirrors as [$selector, $public, $inside, $protocol, $host, $ports]) {
			$rdr .= "rdr on $lan $selector $public -> $inside
";
			$nat["nat on $lan inet proto $protocol from $network to $host$ports -> ($lan)
"] = true;
		}
		return $rdr . ($reflection->helper ? "no nat on $lan inet from ($lan) to $network
" . implode('', array_keys($nat)) : '');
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

	public static function fromInput(mixed $input): self {
		if (!is_array($input) || array_diff(array_keys($input), ['lan_device', 'lan_cidr', 'wan_device', 'wan_cidr', 'entries', 'aliases', 'public_vips'])
			|| (array_key_exists('aliases', $input) && (!is_array($input['aliases']) || !$input['aliases'])) || !is_array($input['entries'] ?? null) || $input['entries'] === []) {
			throw new InvalidArgumentException('Expected nonempty static IPv4 port forwards.');
		}
		$links = [];
		foreach (['lan', 'wan'] as $role) {
			$name = $input[$role . '_device'] ?? null;
			$cidr = $input[$role . '_cidr'] ?? null;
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
		[$public, $wanPrefix] = $links['wan'];
		[$inside, $lanPrefix] = $links['lan'];
		WanAddress::checkOverlap($public, $wanPrefix, $inside, $lanPrefix);
		$rows = PortForwards::validateRows($input['entries'], $input['lan_cidr'], $input['aliases'] ?? []);
		if (in_array(false, array_column($rows, 'enabled'), true)) {
			throw new InvalidArgumentException('A confirmed port forward must be enabled.');
		}
		$names = array_unique(array_column($rows, 'public_vip'));
		$publicIps = $input['public_vips'] ?? [];
		if (!is_array($publicIps) || (array_key_exists('public_vips', $input) && !$publicIps)
			|| array_diff($names, array_keys($publicIps)) || array_diff(array_keys($publicIps), $names)
			|| count(array_unique($publicIps, SORT_REGULAR)) !== count($publicIps)) throw new InvalidArgumentException('Invalid confirmed WAN IP Alias references.');
		foreach ($publicIps as $address) {
			if (!is_string($address) || $address === $public || !LanAddress::isHostOnNetwork($address, LanAddress::network($input['wan_cidr']))) {
				throw new InvalidArgumentException('Invalid confirmed WAN IP Alias address.');
			}
		}
		$input['entries'] = $rows;
		return new self($input);
	}

	public function requirePolicyLinks(?string $lan, ?OutboundNat $nat, ?string $dhcp, ?NeighborDiscovery $nd): void {
		$wan = $this->input['wan_device'];
		if ($lan !== $this->input['lan_device'] || $dhcp !== null || ($nd !== null && $nd->wanDevice !== $wan)
			|| ($nat !== null && ($nat->device !== $wan || $nat->network !== LanAddress::network($this->input['lan_cidr'])))) {
			throw new InvalidArgumentException('Port forwards must use the same static links as the firewall policy.');
		}
	}

	public function requireAssignments(InterfaceBinding $lan, InterfaceBinding $wan): void {
		foreach (['lan' => $lan, 'wan' => $wan] as $role => $binding) {
			if ($binding->device !== $this->input[$role . '_device']
				|| implode('/', $binding->configuredStaticIpv4()) !== $this->input[$role . '_cidr']) {
				throw new DomainException('The saved interfaces differ from the confirmed port forward bindings.');
			}
		}
	}

	public function requireDevices(array $devices): void {
		foreach (['lan', 'wan'] as $role) {
			[$address, $prefix] = explode('/', $this->input[$role . '_cidr'], 2);
			InterfaceBinding::requireStaticIpv4($devices, $this->input[$role . '_device'], $address, (int)$prefix);
		}
		if (isset($this->input['public_vips'])) {
			$owned = VirtualIpReceipt::installed()->owned($devices);
			$device = $this->input['wan_device'];
			foreach ($this->input['public_vips'] as $id => $address) {
				$link = $owned[$id] ?? null;
				if (($link['address'] ?? null) !== $address || $link['role'] !== 'wan' || $link['device'] !== $device ||
					!array_any($devices[$device]['inet'] ?? [], static fn(array $entry): bool => VirtualIpReceipt::recognizes([$link], $device, $entry))) {
					throw new DomainException('Apply the reviewed WAN IP Alias before activating its port forward.');
				}
			}
		}
		$targets = array_fill_keys(array_column($this->input['entries'], 'target'), true);
		foreach ($devices as $device) {
			foreach ($device['inet'] ?? [] as $ip) {
				if (isset($targets[$ip['address']])) {
					throw new DomainException('A port forward target is assigned to the firewall itself.');
				}
			}
		}
	}
}
