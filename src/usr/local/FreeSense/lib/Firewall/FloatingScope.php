<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use FreeSense\Firewall\Aliases\AliasTables;
use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;

/** Floating rule scope. An explicit empty group must never broaden a rule to all interfaces. */
final readonly class FloatingScope {
	public const int MAX_INTERFACES = 128;

	private function __construct(public string $direction, public bool $quick, public array $interfaces) {}

	public static function fromFields(array $fields): self {
		$direction = array_key_exists('direction', $fields) ? $fields['direction'] : 'any';
		$quick = array_key_exists('quick', $fields) ? $fields['quick'] : false;
		$interfaces = array_key_exists('interfaces', $fields) ? $fields['interfaces'] : [];
		if (!in_array($direction, ['in', 'out', 'any'], true) || !is_bool($quick)) {
			throw new InvalidArgumentException('Select a floating direction and a boolean quick setting.');
		}
		if (!is_array($interfaces) || !array_is_list($interfaces) || count($interfaces) > self::MAX_INTERFACES) {
			throw new InvalidArgumentException('Select up to 128 interfaces or groups.');
		}
		$seen = [];
		foreach ($interfaces as $interface) {
			if (!is_string($interface) || (!InterfaceBinding::validRole($interface) && !GroupLinks::validSelector($interface))
				|| isset($seen[$interface])) {
				throw new InvalidArgumentException('Select each assigned interface or saved group once.');
			}
			$seen[$interface] = true;
		}
		return new self($direction, $quick, $interfaces);
	}

	/** Each suffix expands to one PF rule. Only an unrestricted selection yields an unqualified rule. */
	public function bindings(array $roles, array $groups): array {
		if (!$this->interfaces) {
			return [''];
		}
		$unique = [];
		foreach ($this->interfaces as $interface) {
			if (GroupLinks::validSelector($interface)) {
				$members = $groups[$interface] ?? throw new InvalidArgumentException('A selected floating group is missing.');
				if (!is_array($members) || count($members) > 128) {
					throw new InvalidArgumentException('Invalid floating group membership.');
				}
				foreach ($members as $role => $device) {
					if (($roles[$role] ?? null) !== $device) {
						throw new InvalidArgumentException('A floating group member has changed assignment.');
					}
					self::addDevice($unique, $device);
				}
			} else {
				self::addDevice($unique, $roles[$interface] ?? throw new InvalidArgumentException('A selected floating interface is missing.'));
			}
		}
		return array_map(static fn(string $device): string => " on $device", array_keys($unique));
	}

	/** Render in PF grammar order; the policy compiler places these before ordinary ingress rules. */
	public function lines(PolicyRule $rule, AliasTables $tables, array $roles, array $groups, ?PacketTagPolicy $tags = null,
		string $route = '', string $translation = '', array $exempt = [], string $shaping = ''): \Generator {
		$action = match ($rule->action) {
			'block' => 'block drop', 'reject' => 'block return', default => $rule->action,
		};
		$selectors = $rule->matches($tables);
		$devices = $this->bindings($roles, $groups);
		$directions = $tags !== null && $this->direction === 'any' ? ['in', 'out'] : [$this->direction];
		foreach ($directions as $direction) {
			$head = $action . ($direction === 'any' ? '' : ' ' . $direction) . ($rule->log ? ' log' : '') . ($this->quick ? ' quick' : '');
			$proof = $rule->options?->stateless() ? PacketTagPolicy::FLOATING_STATELESS : PacketTagPolicy::FLOATING;
			$permit = $direction === 'in' && $rule->action === 'pass' && $rule->nat64 === null ? $proof : null;
			$variants = $tags?->variants($rule, $permit, !$this->quick) ?? [$rule->action === 'pass' && $rule->nat64 === null ? " tag $proof" : ''];
			$options = ($rule->options?->matches() ?? '') . $shaping;
			foreach ($devices as $on) {
				foreach ($selectors as $selector) {
					$state = $rule->action === 'pass' ? ($rule->options?->state('if-bound', $rule->lineProtocol($selector)) ?? ' keep state (if-bound)') : '';
					foreach ($variants as $variant) {
						// 1.2 negate rule: VPN destinations of a policy-routed pass to "any" go out without the gateway.
						if (str_contains($selector, ' to any')) {
							foreach ($exempt as $network) {
								$line = "$head$on " . preg_replace('/ to any(?= |$)/', ' to ' . $network, $selector, 1) . "$options$variant$state";
								yield $tags?->countLine($line) ?? $line;
							}
						}
						$line = "$head$on$route $selector$options$variant$state$translation";
						yield $tags?->countLine($line) ?? $line;
					}
				}
			}
		}
	}

	private static function addDevice(array &$devices, mixed $device): void {
		if (!is_string($device) || !InterfaceBinding::validDevice($device)) {
			throw new InvalidArgumentException('Invalid resolved floating interface.');
		}
		$devices[$device] = true;
	}
}
