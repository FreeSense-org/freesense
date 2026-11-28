<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use FreeSense\Firewall\Automatic\LocalBroadcastRule;
use DOMDocument;
use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;

/** The internal links and source networks used by local multicast rules. */
final readonly class MulticastLinks extends ScopedRuleLinks {
	protected static function requireFlags(array $devices, string $device): void {
		InterfaceBinding::requireLinkFlags($devices, $device, true);
	}

	protected static function required(array $rules): array {
		$needed = [];
		foreach ($rules as $rule) {
			$traffic = $rule['traffic'] ?? 'transit';
			if ($traffic === 'transit' || $traffic === 'floating' || in_array($traffic, LocalBroadcastRule::TRAFFIC, true)) {
				continue;
			}
			$role = $rule['interface'] ?? null;
			if (!is_string($role) || !InterfaceBinding::validInternalRole($role) || !in_array($traffic, ['local-in','local-out'], true)) {
				throw new InvalidArgumentException('Select a valid internal interface for the local firewall rule.');
			}
			$needed[$role] = ($needed[$role] ?? false) || ($traffic === 'local-in' && ($rule['family'] ?? 'inet') === 'inet');
		}
		ksort($needed, SORT_STRING);
		return $needed;
	}

	/** Include the meaning of the role choices in the draft revision, including the first local rule. */
	public static function editContext(DOMDocument $doc, ?array $assigned = null): array {
		try {
			$bindings = InterfaceBinding::selectableInternalBindings($doc, $assigned);
		} catch (InvalidArgumentException) {
			// Ordinary rules remain editable while the operator repairs an ambiguous assignment.
			return [];
		}
		$context = [];
		foreach ($bindings as $role => $binding) {
			$context[$role] = ['device' => $binding->device];
			try {
				$context[$role]['network'] = $binding->configuredIpv4Network();
			} catch (InvalidArgumentException) {
				// This role can still serve local egress and IPv6 ingress.
			}
		}
		return $context;
	}

	public static function choices(DOMDocument $doc): array {
		$context = self::editContext($doc);
		$ipv4 = array_filter($context, static fn (array $link): bool => isset($link['network']));
		return ['roles' => array_keys($context), 'ipv4IngressRoles' => array_keys($ipv4)];
	}
}
