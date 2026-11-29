<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use FreeSense\Http\FormError;
use DOMDocument;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Firewall\GroupLinks;
use FreeSense\Firewall\Schedules\LocalTime;
use FreeSense\Firewall\Schedules\Schedules;

/** Project an operator's rule list and merge its replacement under the configuration lock. */
final class RuleAccess {
	public static function draft(DOMDocument $document, ApiIdentity $user): array {
		$draft = StoredPolicy::fromDocument($document);
		if ($user->ruleRoles(false) === null) {
			$draft['groupNames'] = array_map(static fn(array $group): string => $group['name'], GroupLinks::editContext($document));
		}
		$editable = $user->ruleRoles(true);
		return ['editable_roles' => $editable] + self::project($draft, $user->ruleRoles(false), $editable);
	}

	/** Expose picker choices to global writers and only the referenced labels to scoped readers. */
	public static function routing(ConfigurationStore $store, DOMDocument $doc, array $rules, bool $editor): array {
		$direct = array_column($rules,'gateway','id');
		$grouped = array_column($rules,'gateway_group','id');
		if (!$editor && !$direct && !$grouped) return [];
		$gateways = $editor || $direct ? \FreeSense\Firewall\GatewayRuleRoutes::individualChoices($store,$doc) : [];
		$groups = [];
		if ($editor || $grouped) {
			$approved = (new \FreeSense\Network\Gateways\GatewayGroupJournal($store->directory))->read()['approved'];
			$groups = \FreeSense\Firewall\GatewayRuleRoutes::choices($approved);
		}
		$result = $editor ? ['routing_gateways'=>(object)$gateways, 'routing_groups'=>(object)$groups] : [];
		if ($direct || $grouped) {
			$labels = [];
			foreach ($direct as $id=>$gateway) $labels[$id] = $gateways[$gateway]['name'] ?? null;
			foreach ($grouped as $id=>$group) $labels[$id] = $groups[$group]['name'] ?? null;
			$result['routing_labels'] = (object)$labels;
		}
		return $result;
	}

	/** What the rule list shows of each schedule its visible rules use (1.2): whether it is active now. */
	public static function schedules(DOMDocument $document, array $rules, ?int $now = null): array {
		$names = array_filter(array_column($rules, 'sched'));
		if ($names === []) return [];
		try {
			$entries = Schedules::entries($document);
		} catch (\InvalidArgumentException) {
			return [];
		}
		$local = LocalTime::of($document, $now ?? time());
		$result = [];
		foreach (array_unique($names) as $name) {
			if (isset($entries[$name])) {
				$result[$name] = ['active' => $entries[$name]->activeAt($local), 'descr' => $entries[$name]->description];
			}
		}
		return ['schedules' => (object)$result];
	}

	private static function revision(string $revision, ?array $editable): string {
		return $editable === null ? $revision : hash('sha256', "fs-rule-scope-v1\n" . implode(',', $editable) . "\n" . $revision);
	}

	private static function ordinaryOn(array $row, array $roles): bool {
		return ($row['traffic'] ?? 'transit') === 'transit' && in_array($row['interface'] ?? 'lan', $roles, true);
	}

	private static function project(array $draft, ?array $visible, ?array $editable): array {
		if ($visible !== null) {
			$draft['rules'] = array_values(array_filter($draft['rules'], static fn(array $row): bool => self::ordinaryOn($row, $visible)));
			if (isset($draft['trackers'])) {
				$draft['trackers'] = array_intersect_key($draft['trackers'], array_flip(array_column($draft['rules'], 'id')));
				if (!$draft['trackers']) { unset($draft['trackers']); }
			}
		}
		$draft['revision'] = self::revision($draft['revision'], $editable);
		return $draft;
	}

	public static function descriptor(array $schema, ApiIdentity $user): array {
		$roles = $user->ruleRoles(true);
		if ($roles === null) {
			return $schema;
		}
		$field = $schema['encoding'] === 'multipart' ? 'file' : 'rules';
		$input = &$schema['fields'][$field];
		unset($input['groupNames']);
		if (isset($input['virtualIps'])) $input['virtualIps'] = array_values(array_filter($input['virtualIps'], static fn(array $row): bool => in_array($row['role'], $roles, true)));
		$input['editableRoles'] = $roles;
		$input['ingressRoles'] = array_values(array_intersect($input['ingressRoles'], $roles));
		$input['dynamicReturnRoles'] = array_values(array_intersect($input['dynamicReturnRoles'], $roles));
		foreach ($input['ingressPassRoles'] as $family => $choices) {
			$input['ingressPassRoles'][$family] = array_values(array_intersect($choices, $roles));
		}
		$input['itemFields']['traffic']['choices'] = ['transit'];
		$input['itemFields']['action']['choices'] = ['pass', 'block'];
		unset($input['itemFields']['direction'], $input['itemFields']['quick'], $input['itemFields']['interfaces'],
			$input['itemFields']['gateway'], $input['itemFields']['gateway_group'], $input['itemFields']['gateway_unavailable']);
		$input['internalRoles'] = $input['ipv4IngressRoles'] = $input['broadcastLinks'] = [];
		return $schema;
	}

	public static function save(ConfigurationStore $store, string $revision, array $rows, callable $authorize): array {
		$roles = [];
		$identify = static function (DOMDocument $document) use ($authorize, &$roles): void {
			$user = $authorize($document);
			if (!$user instanceof ApiIdentity || ($roles = $user->ruleRoles(true)) === []) {
				throw self::forbidden();
			}
		};
		$merge = static function (array $current, array $submitted) use (&$roles): array {
			return $roles === null ? $submitted : self::merge($current, $submitted, $roles);
		};
		$version = static function (string $stored) use (&$roles): string {
			return self::revision($stored, $roles);
		};
		$result = (new StoredPolicy($store))->replace($revision, $rows, $identify, $merge, $version);
		return self::project($result, $roles, $roles);
	}

	private static function forbidden(): FormError {
		return new FormError(403, 'forbidden', 'The credential cannot change these firewall rules.');
	}

	private static function merge(array $current, array $submitted, array $roles): array {
		if (!array_is_list($submitted)) {
			throw new \InvalidArgumentException('Expected an ordered firewall rule list.');
		}
		$byId = array_column($current, null, 'id');
		foreach ($submitted as $row) {
			if (!is_array($row)) {
				throw new \InvalidArgumentException('Expected a firewall rule record.');
			}
			if (array_key_exists('gateway', $row) || array_key_exists('gateway_group', $row) || array_key_exists('gateway_unavailable', $row)) {
				throw self::forbidden();
			}
			if (array_key_exists('id', $row)) {
				$id = $row['id'];
				if (!is_string($id) || !isset($byId[$id]) || !self::ordinaryOn($byId[$id], $roles) || isset($byId[$id]['gateway_group']) || isset($byId[$id]['gateway'])) {
					throw self::forbidden();
				}
				$row += ['interface' => $byId[$id]['interface'] ?? 'lan'];
			}
			if (!self::ordinaryOn($row, $roles)) {
				throw self::forbidden();
			}
		}
		// Keep protected rows in their original sequence and fill the editable slots in submitted order.
		$result = [];
		$next = 0;
		foreach ($current as $row) {
			if (!self::ordinaryOn($row, $roles) || isset($row['gateway_group']) || isset($row['gateway'])) {
				$result[] = $row;
			} elseif (isset($submitted[$next])) {
				$result[] = $submitted[$next++];
			}
		}
		return array_merge($result, array_slice($submitted, $next));
	}
}
