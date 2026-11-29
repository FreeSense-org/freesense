<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use DOMDocument;
use DOMXPath;
use FreeSense\Firewall\Automatic\ManagementPermit;
use FreeSense\Firewall\RuleDescription;
use FreeSense\Firewall\RuleSeparators;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\Native\PfFacts;
use FreeSense\System\Native\SystemInfo;
use Throwable;

/**
 * What the 1.2 rule tabs show besides the saved rules: their separators, the automatic rows at the top of an interface tab
 * (anti-lockout, private and bogon networks) and the state counters of each rule.
 */
final class RuleListView {
	/**
	 * @param list<array> $rules the rules the credential may see
	 * @param ?list<string> $visible interface tabs of a scoped credential, null for all
	 */
	public static function read(DOMDocument $doc, array $rules, ?array $visible, ?PfFacts $facts = null): array {
		$separators = RuleSeparators::draft($doc);
		$rows = $visible === null ? $separators['separators']
			: array_values(array_filter($separators['separators'], static fn(array $row): bool => in_array($row['tab'], $visible, true)));
		$result = ['separator_revision' => $separators['revision'], 'separators' => $rows, 'automatic' => (object)self::automatic($doc, $visible)];
		$counters = self::counters($rules, $facts);
		if ($counters !== null) {
			$result['counters'] = (object)$counters;
		}
		return $result;
	}

	/** @return array<string,list<array{kind:string,ports?:list<int>,sources?:list<string>}>> tab => its automatic block and permit rows */
	private static function automatic(DOMDocument $doc, ?array $visible): array {
		$path = new DOMXPath($doc);
		$result = [];
		try {
			$permit = ManagementPermit::fromDocument($doc)?->input;
			$roles = InterfaceBinding::diagnosticAssignments($doc);
		} catch (Throwable) {
			$permit = null;
			$roles = [];
		}
		if (isset($permit['lockout']) && $permit['lockout'] !== []) {
			$role = array_search($permit['device'], $roles, true);
			if (is_string($role)) {
				$result[$role][] = ['kind' => 'antilockout', 'ports' => $permit['lockout']]
					// A single-interface appliance passes it from these networks only.
					+ (isset($permit['sources']) ? ['sources' => $permit['sources']] : []);
			}
		}
		foreach (['blockpriv' => 'private', 'blockbogons' => 'bogons'] as $element => $kind) {
			foreach ($path->query("/*/interfaces/*[enable][$element]") as $interface) {
				$result[$interface->nodeName][] = ['kind' => $kind];
			}
		}
		return $visible === null ? $result : array_intersect_key($result, array_flip($visible));
	}

	/**
	 * Counters of the loaded rules, by saved rule id. Only a rule with a description carries its own identifier in the
	 * packet filter. Null when the kernel cannot be read.
	 * @return ?array<string,array{evaluations:int,packets:int,bytes:int,states:int,state_creations:int}>
	 */
	private static function counters(array $rules, ?PfFacts $facts): ?array {
		$trackers = RuleDescription::trackers($rules);
		if ($trackers === [] || ($facts === null && PHP_OS !== 'FreeBSD')) {
			return null;
		}
		try {
			$loaded = ($facts ?? new SystemInfo())->pfRules();
		} catch (Throwable) {
			return null;
		}
		$ids = array_flip($trackers);
		$result = [];
		foreach ($loaded as $row) {
			if (preg_match('/ ridentifier ([0-9]+)/', (string)($row['rule'] ?? ''), $match) !== 1 || !isset($ids[(int)$match[1]])) {
				continue;
			}
			$id = $ids[(int)$match[1]];
			$result[$id] ??= ['evaluations' => 0, 'packets' => 0, 'bytes' => 0, 'states' => 0, 'state_creations' => 0];
			foreach (array_keys($result[$id]) as $name) {
				$result[$id][$name] += (int)($row[$name] ?? 0);
			}
		}
		return $result;
	}
}
