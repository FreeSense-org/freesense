<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Network\Gateways\DynamicGateway;
use FreeSense\Network\Gateways\GatewayGroupGeneration;
use FreeSense\Network\Gateways\GatewayLoadBalancing;
use FreeSense\Network\IpLiteral;
use FreeSense\System\Misc\MiscSettings;
use FreeSense\Network\Gateways\GatewaySource;
use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Gateways\GatewayGroupActivation;
use FreeSense\Network\Gateways\GatewayGroupJournal;
use InvalidArgumentException;

/** Routing choices for a single reviewed policy. Native next hops always come from the approved member links. */
final readonly class GatewayRuleRoutes {
	public const array UNAVAILABLE = ['fallback','skip'];
	private function __construct(public GatewayGroupGeneration $approval, private array $selected, public ?IndividualGatewayRoutes $individual = null, public bool $sticky = false,
		public bool $skipDown = false) {}

	/** Shared System lock covers these exact active and in-flight gateway dependencies. */
	private static function owned(ConfigurationStore $store): array {
		$journal = (new ActivationJournal($store->directory))->read();
		$sets = [];
		foreach ([$journal['current'],$journal['pending']['target'] ?? null] as $entry) {
			$routes = $entry['candidate']->gatewayRoutes ?? null;
			if ($routes !== null) $sets[] = $routes;
		}
		return $sets;
	}

	public static function requireWanOwners(ConfigurationStore $store,DOMDocument $doc): void {
		foreach (self::owned($store) as $routes) $routes->individual?->requireAssignments($doc,true);
	}

	public static function requireNamedOwners(ConfigurationStore $store,array $next): void {
		$specs = array_column($next['definitions']['gateways'],null,'id');
		foreach (self::owned($store) as $routes) {
			$direct = $routes->individual?->bindings ?? [];
			foreach ($direct + $routes->approval->gateways as $id=>$bound) {
				if (DynamicGateway::builtinId($id)) continue;
				$spec = $specs[$id] ?? [];
				if (!($spec['enabled'] ?? false) || ($next['gateways'][$id] ?? null) !== $bound['link']
					|| ($spec['monitor_disabled'] ?? false) !== $bound['monitor_disabled']) {
					$kind = isset($direct[$id]) ? 'individual gateway rules' : 'gateway group rules';
					throw new DomainException("Withdraw the affected $kind and finish any pending firewall operation before changing their gateway.");
				}
				if (isset($routes->approval->gateways[$id]) && ($spec['weight'] ?? 1) !== ($routes->approval->weights[$id] ?? 1)) {
					throw new DomainException('Withdraw the affected gateway group rules before changing an approved member weight.');
				}
			}
		}
	}

	public function withSticky(bool $sticky): self {
		$sticky = $sticky && (bool)$this->approval->groups;
		return $this->sticky === $sticky ? $this : new self($this->approval,$this->selected,$this->individual,$sticky,$this->skipDown);
	}

	/** System > Advanced > Miscellaneous "Skip rules when gateway is down" (1.2 `skip_rules_gw_down`) for every rule. */
	public function withSkipDown(bool $skip): self {
		return $this->skipDown === $skip ? $this : new self($this->approval,$this->selected,$this->individual,$this->sticky,$skip);
	}

	public static function choices(GatewayGroupGeneration $approval): array {
		$choices = [];
		foreach ($approval->groups as $id=>$group) {
			$gateway = $approval->gateways[$group->members[0]['gateway']]['link']['gateway'];
			$choices[$id] = ['name'=>$group->name,'family'=>IpLiteral::parse($gateway)->version() === 4 ? 'inet' : 'inet6'];
		}
		return $choices;
	}

	public static function individualChoices(ConfigurationStore $store,DOMDocument $doc): array {
		return IndividualGatewayRoutes::choices($store,$doc);
	}

	public function keys(): array {
		$keys = array_keys($this->approval->groups);
		foreach (array_keys($this->individual?->bindings ?? []) as $id) $keys[] = 'gateway:'.$id;
		sort($keys,SORT_STRING);
		return $keys;
	}

	public function authorityDigest(): string {
		return $this->individual === null ? $this->approval->digest : hash('sha256',"freesense-rule-gateways-v2\n".$this->approval->digest
			.json_encode(DynamicGateway::stableBindings($this->individual->bindings),JSON_THROW_ON_ERROR));
	}

	public static function references(array $rules): array {
		$ids = [];
		foreach ($rules as $rule) {
			$key = $rule->routingTarget();
			if ($key !== null) $ids[$key] = true;
		}
		ksort($ids,SORT_STRING);
		return array_keys($ids);
	}

	public static function validateSaved(ConfigurationStore $store,DOMDocument $doc,array $rows,array $existing): void {
		$choices = $individual = null;
		foreach ($rows as $row) {
			if (isset($row['gateway'])) {
				$id = $row['gateway'];
				if (!$row['enabled'] && ($existing[$row['id']]['gateway'] ?? null) === $id) continue;
				$individual ??= self::individualChoices($store,$doc);
				// A NAT64 rule leaves as IPv4, so its gateway is an IPv4 one (1.2).
				if (($individual[$id]['family'] ?? null) !== self::egressFamily($row)) {
					throw new InvalidArgumentException('Select an independently approved gateway of the rule address family.');
				}
				continue;
			}
			$id = $row['gateway_group'] ?? null;
			if ($id === null) continue;
			// An obsolete disabled row may be retained or removed while repairing the catalog.
			if (!$row['enabled'] && ($existing[$row['id']]['gateway_group'] ?? null) === $id) continue;
			if ($choices === null) {
				$approval = (new GatewayGroupJournal($store->directory))->read()['approved'];
				$choices = self::choices($approval);
			}
			if (($choices[$id]['family'] ?? null) !== self::egressFamily($row)) {
				throw new InvalidArgumentException('Select an approved gateway group from the same address family.');
			}
			self::requireSupportedRecovery($approval->groups[$id]->keepFailoverStates);
		}
	}

	private static function egressFamily(array $row): string {
		return isset($row['nat64']) ? 'inet' : ($row['family'] ?? 'inet');
	}

	public static function observer(ConfigurationStore $store): Closure {
		return static function(DOMDocument $doc,array $ids,?string $expected = null) use ($store): self {
			$groups = $direct = [];
			foreach ($ids as $id) {
				if (str_starts_with($id,'gateway:')) $direct[] = substr($id,8);
				else $groups[] = $id;
			}
			$now = time();
			$selection = $groups ? (new GatewayGroupActivation($store))->ruleSelection($doc,$now,$groups,$direct ? null : $expected)
				: ['approval'=>GatewayGroupGeneration::empty(),'groups'=>[]];
			$individual = $direct ? IndividualGatewayRoutes::observe($store,$doc,$now,$direct) : null;
			$current = self::fromSelection($selection['approval'],$selection['groups'],$individual);
			if ($expected !== null && !hash_equals($current->authorityDigest(),$expected)) throw new DomainException('The approved routing target changed. Review this rule again.');
			return $current;
		};
	}

	public static function forRules(DOMDocument $doc,array $rules,?callable $observe): ?self {
		$ids = self::references($rules);
		if (!$ids) return null;
		if ($observe === null) throw new DomainException('Review the referenced gateways through the confirmed routing owner.');
		$current = $observe($doc,$ids);
		if (!$current instanceof self || $current->keys() !== $ids) throw new DomainException('The gateway group selection is incomplete.');
		$current = $current->withSkipDown(MiscSettings::skipRulesWhenDown($doc));
		return $current->approval->groups ? $current->withSticky(GatewayLoadBalancing::draft($doc)['sticky']) : $current;
	}

	public function comment(array $rules): string {
		return '# FreeSense rule gateways '.hash('sha256',json_encode([$this->input(),$rules],JSON_THROW_ON_ERROR))."\n";
	}

	/** Consume the one locked result from GatewayGroupActivation::ruleSelection(). */
	public static function fromSelection(GatewayGroupGeneration $approval, array $decisions, ?IndividualGatewayRoutes $individual = null): self {
		if (array_keys($approval->groups) !== array_keys($decisions)) throw new InvalidArgumentException('Missing approved group decisions.');
		$selected = [];
		foreach ($approval->groups as $id=>$group) {
			$row = $decisions[$id];
			$paths = $row['paths'] ?? null;
			if (!is_array($paths) || ($row['members'] ?? null) !== array_keys($paths)
				|| ($row['state'] ?? null) !== ($paths ? 'available' : 'unavailable')) throw new InvalidArgumentException('Inconsistent gateway group decisions.');
			$tiers = array_column($group->members,'tier','gateway');
			if (!array_key_exists('tier',$row) || $row['tier'] !== ($paths ? ($tiers[array_key_first($paths)] ?? null) : null)) {
				throw new InvalidArgumentException('The reported tier differs from its selected members.');
			}
			$selected[$id] = [];
			foreach ($paths as $member=>$path) {
				$link = $approval->gateways[$member]['link'] ?? null;
				if ($link === null || ($path['device'] ?? null) !== $link['device'] || ($path['gateway'] ?? null) !== GatewaySource::destination($link)
					|| !is_string($path['source'] ?? null)) throw new InvalidArgumentException('A selected next hop differs from its approved link.');
				$selected[$id][$member] = $path['source'];
			}
		}
		return self::checked($approval,$selected,$individual);
	}

	public static function fromInput(mixed $input): self {
		$skip = is_array($input) && array_key_exists('skip_down',$input);
		if ($skip) {
			if ($input['skip_down'] !== true || array_key_last($input) !== 'skip_down') throw new InvalidArgumentException('Invalid reviewed gateway down setting.');
			unset($input['skip_down']);
		}
		$sticky = is_array($input) && array_key_exists('sticky',$input);
		if ($sticky) {
			if ($input['sticky'] !== true || array_key_last($input) !== 'sticky'
				|| empty($input['approval']['groups'])) throw new InvalidArgumentException('Invalid reviewed sticky connections setting.');
			unset($input['sticky']);
		}
		if (!is_array($input) || !in_array(array_keys($input),[['approval','selected'],['approval','selected','individual']],true) || !is_array($input['selected'])) {
			throw new InvalidArgumentException('Invalid reviewed gateway rule inputs.');
		}
		return self::checked(GatewayGroupGeneration::fromInput($input['approval']),$input['selected'],
			array_key_exists('individual',$input) ? IndividualGatewayRoutes::fromInput($input['individual']) : null)->withSticky($sticky)->withSkipDown($skip);
	}

	public function input(): array {
		return ['approval'=>$this->approval->input(),'selected'=>$this->selected]
			+ ($this->individual === null ? [] : ['individual'=>$this->individual->input()]) + ($this->sticky ? ['sticky'=>true] : [])
			+ ($this->skipDown ? ['skip_down'=>true] : []);
	}

	private static function checked(GatewayGroupGeneration $approval, array $selected, ?IndividualGatewayRoutes $individual): self {
		if ((!$approval->groups && $individual === null) || array_keys($selected) !== array_keys(
			$approval->groups)) throw new InvalidArgumentException('Invalid selected gateway groups.');
		foreach ($approval->groups as $id=>$group) {
			self::requireSupportedRecovery($group->keepFailoverStates);
			$pool = $selected[$id];
			if (!is_array($pool)) throw new InvalidArgumentException('A reviewed route pool must be a member map.');
			$expected = [];
			$tier = null;
			foreach ($group->members as $member) {
				$key = $member['gateway'];
				if (!array_key_exists($key,$pool)) continue;
				$expected[] = $key;
				$tier ??= $member['tier'];
				$link = $approval->gateways[$key]['link'];
				$source = $pool[$key];
				if ($member['tier'] !== $tier || !is_string($source) || !GatewaySource::acceptsSource($link,$source)) {
					throw new InvalidArgumentException('Each next hop must use the active tier and its approved source.');
				}
			}
			if (array_keys($pool) !== $expected) throw new InvalidArgumentException('Selected next hops must occur in their approved order.');
		}
		if ($individual !== null && $approval->gateways) {
			foreach (array_intersect_key($individual->bindings,$approval->gateways) as $id=>$binding) {
				if (!DynamicGateway::same($binding['link'],$approval->gateways[$id]['link'])
					|| $binding['monitor_disabled'] !== $approval->gateways[$id]['monitor_disabled']) throw new InvalidArgumentException('The same gateway has conflicting approvals.');
			}
			\FreeSense\Network\Routing\StaticRouteReceipt::gatewayLinks($approval->gateways + $individual->bindings);
		}
		return new self($approval,$selected,$individual);
	}

	private static function requireSupportedRecovery(string $preference): void {
		if ($preference === 'kill') {
			throw new InvalidArgumentException('This gateway group requests state retirement. Select and approve a keep-states group before using it on a firewall rule.');
		}
	}


	/** Null skips this row entirely. An empty clause retains a pass through the normal FIB, without implicit reply-to. */
	public function routeTo(string $id, RuleFamily $family, string $whenUnavailable): ?string {
		if (!in_array($whenUnavailable,self::UNAVAILABLE,true)) throw new InvalidArgumentException('Select a supported unavailable gateway action.');
		if ($this->skipDown) $whenUnavailable = 'skip';
		if (str_starts_with($id,'gateway:')) {
			if ($this->individual === null) throw new InvalidArgumentException('Missing individual gateway approval.');
			return $this->individual->routeTo(substr($id,8),$family,$whenUnavailable);
		}
		$group = $this->approval->groups[$id] ?? throw new InvalidArgumentException('This rule requires an approved gateway group.');
		$link = $this->approval->gateways[$group->members[0]['gateway']]['link'];
		if (IpLiteral::parse($link['gateway'])->version() !== ($family === RuleFamily::Ipv4 ? 4 : 6)) {
			throw new InvalidArgumentException('Select a gateway group from this rule address family.');
		}
		$members = array_keys($this->selected[$id]);
		if (!$members) return $whenUnavailable === 'skip' ? null : '';
		$weights = [];
		foreach ($members as $key) $weights[$key] = $this->approval->weights[$key] ?? 1;
		$paths = [];
		foreach (GatewayLoadBalancing::repetitions($weights) as $key=>$count) {
			$link = $this->approval->gateways[$key]['link'];
			$path = '('.$link['device'].' '.GatewaySource::destination($link).')';
			for ($i = 0; $i < $count; ++$i) $paths[] = $path;
		}
		if (count($paths) === 1) return ' route-to '.$paths[0];
		return ' route-to { '.implode(' ', $paths).' } round-robin'.($this->sticky ? ' sticky-address' : '');
	}
}
