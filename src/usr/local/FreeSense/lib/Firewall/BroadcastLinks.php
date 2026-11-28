<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use FreeSense\Firewall\Automatic\LocalBroadcastRule;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use InvalidArgumentException;

/** The disjoint internal IPv4 networks used for receiving and emitting local broadcasts. */
final readonly class BroadcastLinks extends ScopedRuleLinks {
	protected static function required(array $rules): array {
		$needed = [];
		foreach ($rules as $rule) {
			if (!in_array($rule['traffic'] ?? null, LocalBroadcastRule::TRAFFIC, true)) {
				continue;
			}
			$roles = [$rule['interface'] ?? null];
			if ($rule['traffic'] === 'broadcast-out') {
				$roles[] = $rule['source'] ?? null;
			}
			foreach ($roles as $role) {
				if (!is_string($role) || !InterfaceBinding::validInternalRole($role)) {
					throw new InvalidArgumentException('Select an internal role for each broadcast link.');
				}
				$needed[$role] = true;
			}
		}
		ksort($needed, SORT_STRING);
		return $needed;
	}

	protected static function requireFlags(array $devices, string $device): void {
		InterfaceBinding::requireLinkFlags($devices, $device);
		$flags = $devices[$device]['flags'];
		if (!in_array('BROADCAST', $flags, true) || in_array('POINTOPOINT', $flags, true)) {
			throw new InvalidArgumentException("The selected $device interface must support IPv4 link broadcasts.");
		}
	}

	private static function address(string $network): string {
		$ip = IpLiteral::ipv4HostOrNetwork($network);
		if ($ip === null || !$ip->isNetwork() || !$ip->isIpv4Unicast() || $ip->prefix < 1 || $ip->prefix > 30) {
			throw new InvalidArgumentException('Choose a static IPv4 network with a usable directed broadcast.');
		}
		$first = ip2long(explode('/', $network, 2)[0]);
		$last = long2ip($first | ((1 << (32 - $ip->prefix)) - 1));
		if (!IpLiteral::parse($last)->isIpv4Unicast()) {
			throw new InvalidArgumentException('The directed broadcast falls outside the unicast IPv4 address space.');
		}
		return $last;
	}

	public function directed(string $role): string {
		return self::address($this->network($role));
	}

	/** Publish valid endpoints once. The editor can compare their numeric IPv4 intervals. */
	public static function choices(array $context): array {
		$choices = [];
		foreach ($context as $role => $link) {
			if (isset($link['network'])) {
				try {
					$last = self::address($link['network']);
				} catch (InvalidArgumentException) {
					continue;
				}
				$first = explode('/', $link['network'], 2)[0];
				$choices[$role] = ['address' => $last, 'network' => $link['network'], 'first' => ip2long($first), 'last' => ip2long($last)];
			}
		}
		return $choices;
	}

	protected function requireRules(array $rules): void {
		foreach (array_keys($this->input) as $role) {
			$this->directed($role);
		}
		foreach ($rules as $rule) {
			if (($rule['traffic'] ?? null) === 'broadcast-out') {
				$origin = IpLiteral::parse($this->network($rule['source']));
				if ($origin->overlaps(IpLiteral::parse($this->network($rule['interface'])))) {
					throw new InvalidArgumentException('The broadcast source and egress interfaces require disjoint IPv4 networks.');
				}
			}
		}
	}

	/** The same confirmed map may also contain local multicast permissions. */
	public function requireCompatible(?MulticastLinks $multicast): void {
		if ($multicast === null) {
			return;
		}
		$devices = array_flip(array_map(static fn (array $link): string => $link['device'], $this->input));
		foreach ($multicast->input as $role => $link) {
			$shared = $this->input[$role] ?? null;
			if ((isset($devices[$link['device']]) && $devices[$link['device']] !== $role)
				|| ($shared !== null && ($shared['device'] !== $link['device']
					|| (isset($link['network']) && $shared['network'] !== $link['network'])))) {
				throw new InvalidArgumentException('The confirmed local firewall rules disagree about their assigned links.');
			}
		}
	}
}
