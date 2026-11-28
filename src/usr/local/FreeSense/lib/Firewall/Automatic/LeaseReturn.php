<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Automatic;

use FreeSense\Firewall\Aliases\AliasTables;
use FreeSense\Firewall\PolicyRule;
use FreeSense\Firewall\RuleFamily;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\WanAddress;
use FreeSense\Network\Interfaces\WanLease;
use InvalidArgumentException;

/** Immutable return path and state owner for one reviewed DHCP WAN rule generation. */
final readonly class LeaseReturn {
	public array $tuple;
	public string $label;
	public string $tag;

	public function __construct(array $tuple, string $revision, AliasTables $tables) {
		$device = $tuple['device'] ?? null;
		$address = $tuple['address'] ?? null;
		$prefix = $tuple['prefix'] ?? null;
		$gateway = $tuple['gateway'] ?? null;
		if (count($tuple) !== 4 || !is_string($device) || !InterfaceBinding::validDevice($device)
			|| !is_string($address) || !is_int($prefix) || $prefix < 1 || $prefix > 31 || !is_string($gateway)
			|| str_starts_with($address, '169.254.') || str_starts_with($gateway, '169.254.')) {
			throw new InvalidArgumentException('Invalid confirmed WAN lease return path.');
		}
		WanAddress::checkGateway($address, (string)$prefix, $gateway);
		$this->tuple = compact('device', 'address', 'prefix', 'gateway');
		// An alias used by an earlier block can narrow a later pass without changing the rule revision.
		$inputs = [$revision, $this->tuple, $tables->native];
		if ($tables->portSets !== []) {
			$inputs[] = $tables->portSets;
		}
		$generation = json_encode($inputs, JSON_THROW_ON_ERROR);
		$suffix = substr(hash('sha256', "freesense-lease-return-v1\n" . $generation), 0, 32);
		$this->label = 'fs12_lease_' . $suffix;
		$this->tag = 'FS_LEASE_' . $suffix;
	}

	public static function observed(WanLease $lease): array {
		return ['device' => $lease->device, 'address' => $lease->address, 'prefix' => $lease->prefix, 'gateway' => $lease->gateway];
	}

	public static function applies(PolicyRule $rule): bool {
		return $rule->routingTarget() === null && $rule->local === null && $rule->interface === 'wan' && $rule->action === 'pass' && $rule->family === RuleFamily::Ipv4;
	}
}
