<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use DOMDocument;
use DomainException;
use InvalidArgumentException;

/** Plan ownership-preserving ifconfig operations from one complete kernel membership snapshot. */
final readonly class NativeGroupMembership {
	public array $groups;

	public function __construct(array $groups) {
		$normalized = [];
		foreach ($groups as $name => $devices) {
			if (!is_string($name) || !InterfaceGroup::validName($name) || !is_array($devices) || !array_is_list($devices)) {
				throw new InvalidArgumentException('Invalid native interface group record.');
			}
			$seen = [];
			foreach ($devices as $device) {
				if (!is_string($device) || !InterfaceBinding::validDevice($device) || str_starts_with($device, 'ipsec') || isset($seen[$device])) {
					throw new InvalidArgumentException('Invalid or repeated native interface group device.');
				}
				$seen[$device] = true;
			}
			sort($devices, SORT_STRING);
			$normalized[$name] = $devices;
		}
		ksort($normalized, SORT_STRING);
		$this->groups = $normalized;
	}

	public static function desired(DOMDocument $doc): self {
		$groups = InterfaceGroups::catalog($doc);
		$available = $groups ? InterfaceBinding::diagnosticAssignments($doc) : [];
		$result = [];
		foreach ($groups as $group) {
			$result[$group->name] = [];
			foreach ($group->members as $role) {
				$result[$group->name][] = $available[$role] ?? throw new DomainException('A configured group member has no enabled assignment.');
			}
		}
		return new self($result);
	}

	/** An interrupted transition may own any intermediate set between its predecessor and target. */
	public function changes(array $snapshot, self $before, self $pending): array {
		$remove = $add = $actual = [];
		$names = array_keys($before->groups + $pending->groups + $this->groups);
		foreach ($names as $name) {
			if (isset($snapshot['interfaces'][$name])) {
				throw new DomainException("A kernel interface already uses the group name $name.");
			}
			$current = $snapshot['groups'][$name] ?? [];
			$owned = $before->groups[$name] ?? [];
			$target = $pending->groups[$name] ?? [];
			if (array_diff($current, $owned, $target)) {
				throw new DomainException("The $name kernel group contains an independently managed interface.");
			}
			// Stable members may disappear when a physical interface is detached. A present device
			// losing a stable membership indicates that another owner has changed this group.
			foreach (array_intersect($owned, $target) as $device) {
				if (isset($snapshot['interfaces'][$device]) && !in_array($device, $current, true)) {
					throw new DomainException("A managed membership in $name changed outside FreeSense.");
				}
			}
			$want = $this->groups[$name] ?? [];
			foreach (array_diff($current, $want) as $device) {
				$remove[] = [$device, '-group', $name];
			}
			foreach (array_diff($want, $current) as $device) {
				if (!isset($snapshot['interfaces'][$device])) {
					throw new DomainException("The $device member of $name is absent.");
				}
				$add[] = [$device, 'group', $name];
			}
			$actual[$name] = $current;
		}
		return ['before' => (new self($actual))->groups, 'commands' => [...$remove, ...$add]];
	}
}
