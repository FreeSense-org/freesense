<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use DOMDocument;
use DomainException;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\InterfaceGroups;
use InvalidArgumentException;

/** The immutable role-to-device map of each group referenced by an enabled firewall rule. */
final readonly class GroupLinks {
	private function __construct(public array $input) {}

	public static function validSelector(string $value): bool {
		return preg_match('/\Agroup:[a-f0-9]{32}\z/', $value) === 1;
	}

	/** Names and ordered member identities used by the editor and its optimistic concurrency check. */
	public static function editContext(DOMDocument $doc): array {
		$result = [];
		foreach (InterfaceGroups::catalog($doc) as $group) {
			$result['group:' . $group->id] = ['name' => $group->name, 'members' => $group->members];
		}
		return $result;
	}

	public static function validateReferences(array $rules, array $available): void {
		if (array_diff_key(self::selected($rules), $available)) {
			throw new InvalidArgumentException('Select an existing interface group for each group rule.');
		}
	}

	private static function selected(array $rules): array {
		$needed = [];
		foreach ($rules as $rule) {
			if (($rule['traffic'] ?? null) === 'floating') {
				foreach (FloatingScope::fromFields($rule)->interfaces as $selector) {
					if (self::validSelector($selector)) {
						$needed[$selector] = true;
					}
				}
				continue;
			}
			$role = $rule['interface'] ?? 'lan';
			if (is_string($role) && self::validSelector($role)) {
				if (($rule['traffic'] ?? 'transit') !== 'transit') {
					throw new InvalidArgumentException('Only ordinary ingress rules may target an interface group.');
				}
				$needed[$role] = true;
			}
		}
		return $needed;
	}

	public static function fromDocument(DOMDocument $doc, array $rules): ?self {
		$needed = self::selected($rules);
		if (!$needed) {
			return null;
		}
		$roles = InterfaceBinding::diagnosticAssignments($doc);
		$input = [];
		foreach (InterfaceGroups::catalog($doc) as $group) {
			$key = 'group:' . $group->id;
			if (!isset($needed[$key])) {
				continue;
			}
			$input[$key] = [];
			foreach ($group->members as $role) {
				$input[$key][$role] = $roles[$role] ?? throw new InvalidArgumentException('A firewall group member is unavailable.');
			}
		}
		return self::checked($input, $needed);
	}

	public static function fromInput(array $input, array $rules): ?self {
		return self::checked($input, self::selected($rules));
	}

	private static function checked(array $input, array $needed): ?self {
		if (array_diff_key($needed, $input) || array_diff_key($input, $needed)) {
			throw new InvalidArgumentException('The candidate must bind exactly the groups used by its rules.');
		}
		$owners = $devices = [];
		foreach ($input as $members) {
			if (!is_array($members) || count($members) > 128) {
				throw new InvalidArgumentException('Invalid interface group member map.');
			}
			foreach ($members as $role => $device) {
				if (!is_string($role) || !InterfaceBinding::validRole($role) || !is_string($device) || !InterfaceBinding::validDevice($device)
					|| str_starts_with($device, 'ipsec') || ($owners[$device] ?? $role) !== $role || ($devices[$role] ?? $device) !== $device) {
					throw new InvalidArgumentException('An interface group member is invalid or ambiguously assigned.');
				}
				$owners[$device] = $role;
				$devices[$role] = $device;
			}
		}
		return $input ? new self($input) : null;
	}

	public function requireAssignments(DOMDocument $doc, array $rules): void {
		if (self::fromDocument($doc, $rules)?->input !== $this->input) {
			throw new DomainException('The reviewed interface group membership or device assignment changed.');
		}
	}

	/** Pinned ordering puts user-defined groups, in configured order, before individual interface rules. */
	public function order(array $rules): array {
		$byGroup = array_fill_keys(array_keys($this->input), []);
		$ordinary = [];
		foreach ($rules as $rule) {
			if (array_key_exists($rule->interface, $byGroup)) {
				$byGroup[$rule->interface][] = $rule;
			} else {
				$ordinary[] = $rule;
			}
		}
		$byGroup[] = $ordinary;
		return array_merge(...array_values($byGroup));
	}

	public function requirePolicyLinks(?string $lan, ?string $wan, array $other): void {
		$devices = $roles = [];
		foreach ($other as $links) {
			foreach ($links as $role => $binding) {
				$devices[$binding['device']] = $role;
				$roles[$role] = $binding['device'];
			}
		}
		foreach ($this->input as $members) {
			foreach ($members as $role => $device) {
				if (($role === 'lan') !== ($device === $lan) || ($wan !== null && (($role === 'wan') !== ($device === $wan)))
					|| ($devices[$device] ?? $role) !== $role || ($roles[$role] ?? $device) !== $device) {
					throw new InvalidArgumentException('A group member conflicts with the reviewed firewall assignments.');
				}
			}
		}
	}

	public function requireDevices(array $observed): void {
		$checked = [];
		foreach ($this->input as $members) {
			foreach ($members as $device) {
				if (!isset($checked[$device])) {
					InterfaceBinding::requireLinkFlags($observed, $device);
					$checked[$device] = true;
				}
			}
		}
	}
}
