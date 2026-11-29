<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Gateways;

use FreeSense\Network\Routing\RouteGateway;
use FreeSense\Network\Routing\StaticRoute;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/** Ordered alternatives for one address family. A tier decision alone grants no forwarding authority. */
final readonly class GatewayGroup {
	public const array TRIGGERS = ['down'=>'Member Down', 'downloss'=>'Packet Loss', 'downlatency'=>'High Latency',
		'downlosslatency'=>'Packet Loss or High Latency'];
	public const array RECOVERY = [''=>'Use global behavior (default)', 'keep'=>'Keep states on gateway recovery',
		'kill'=>'Kill states on gateway recovery'];
	public const int MAX_MEMBERS = StaticRouting::MAX_GATEWAYS + 2;
	public const int MAX_TIER = 5;

	private function __construct(public string $id, public string $name, public string $description, public string $trigger,
		public string $keepFailoverStates, public array $members) {}

	public static function fromFields(array $row): self {
		if (array_diff(array_keys($row), ['id','name','description','trigger','keep_failover_states','members'])) {
			throw new InvalidField('members','A gateway group contains an unknown field.');
		}
		if (!is_string($row['id'] ?? null) || !TextFormat::Identifier128->accepts($row['id'])) throw new InvalidField('id','Select a valid gateway group.');
		if (!is_string($row['name'] ?? null) || !RouteGateway::validName($row['name'])) {
			throw new InvalidField('name','Choose an available gateway group name of 1–31 letters, digits or underscores.');
		}
		$description = array_key_exists('description',$row) ? $row['description'] : '';
		if (!is_string($description) || strlen($description) > 128 || !TextFormat::PrintableLine->accepts($description)) {
			throw new InvalidField('description','Enter one line of up to 128 bytes.');
		}
		$trigger = array_key_exists('trigger',$row) ? $row['trigger'] : 'down';
		$recovery = array_key_exists('keep_failover_states',$row) ? $row['keep_failover_states'] : '';
		if (!is_string($trigger) || !isset(self::TRIGGERS[$trigger])) throw new InvalidField('trigger','Select a gateway group trigger.');
		if (!is_string($recovery) || !isset(self::RECOVERY[$recovery])) throw new InvalidField('keep_failover_states','Select the behavior on gateway recovery.');
		$rows = $row['members'] ?? null;
		if (!is_array($rows) || !array_is_list($rows) || !$rows || count($rows) > self::MAX_MEMBERS) {
			throw new InvalidField('members','Choose between one and '.self::MAX_MEMBERS.' gateway members.');
		}
		$members = [];
		foreach ($rows as $member) {
			if (!is_array($member) || array_diff(array_keys($member), ['gateway','tier','vip'])) throw new InvalidField('members','Unexpected gateway member fields.');
			$id = $member['gateway'] ?? null;
			$tier = $member['tier'] ?? null;
			if (!is_string($id) || !StaticRoute::validGateway($id) || isset($members[$id])) throw new InvalidField('members','Select each gateway once.');
			if (!is_int($tier) || $tier < 1 || $tier > self::MAX_TIER) throw new InvalidField('members','Assign each selected gateway to tier 1 through 5.');
			$members[$id] = ['gateway'=>$id, 'tier'=>$tier];
			if (array_key_exists('vip',$member)) {
				if (!is_string($member['vip']) || !TextFormat::Identifier128->accepts($member['vip'])) throw new InvalidField('members','Select an interface address or a valid virtual IP.');
				$members[$id]['vip'] = $member['vip'];
			}
		}
		return new self($row['id'],$row['name'],$description,$trigger,$recovery,array_values($members));
	}

	public function fields(): array {
		return ['id'=>$this->id,'name'=>$this->name,'trigger'=>$this->trigger,'members'=>$this->members]
			+ ($this->keepFailoverStates === '' ? [] : ['keep_failover_states'=>$this->keepFailoverStates])
			+ ($this->description === '' ? [] : ['description'=>$this->description]);
	}

	/** Compare only reviewed gateway identities with observations from GatewayMonitor::groupInputs(). */
	public function select(array $reviewed, array $observed): array {
		$tier = null;
		$members = [];
		foreach ($this->members as $member) {
			$id = $member['gateway'];
			$expected = $reviewed[$id] ?? null;
			$current = $observed[$id] ?? null;
			$key = $expected['binding'] ?? null;
			$unmonitored = $expected['monitor_disabled'] ?? null;
			if (!is_string($key) || preg_match('/\A[0-9a-f]{64}\z/',$key) !== 1 || ($current['binding'] ?? null) !== $key || !is_bool($unmonitored)) continue;
			$health = $current['health'] ?? null;
			if ($unmonitored !== ($health === 'unmonitored')) continue;
			$eligible = match ($health) {
				// `pending` occurs only for firewall rules: not reported yet, so not known to be down.
				'healthy','warning','unmonitored','pending'=>true,
				'high_loss'=>in_array($this->trigger,['down','downlatency'],true),
				'high_latency'=>in_array($this->trigger,['down','downloss'],true),
				default=>false,
			};
			if (!$eligible || ($tier !== null && $member['tier'] > $tier)) continue;
			if ($tier !== $member['tier']) {
				$tier = $member['tier'];
				$members = [];
			}
			$members[] = $id;
		}
		return ['state'=>$members ? 'available' : 'unavailable', 'tier'=>$tier, 'members'=>$members];
	}
}
