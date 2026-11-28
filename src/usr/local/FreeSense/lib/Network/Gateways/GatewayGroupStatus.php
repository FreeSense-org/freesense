<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Gateways;

/** Project approved member identities and the evaluator's complete tier decision for a status-only reader. */
final class GatewayGroupStatus {
	private array $gateways = [];
	private array $groups = [];
	private array $counts = ['online'=>0,'degraded'=>0,'down'=>0,'pending'=>0,'absent'=>0,'stale'=>0,'unavailable'=>0];

	public function gateway(string $id,array $approved,?array $native,?array $observed): void {
		$link = $approved['link'];
		$binding = GatewayMonitor::identity($link);
		$bound = ($observed['binding'] ?? null) === $binding;
		$detail = $bound ? $observed['detail'] : null;
		$state = $detail['state'] ?? 'unavailable';
		$reason = $detail['reason'] ?? 'The gateway is no longer confirmed on its approved interface.';
		$at = $detail['sampled_at'] ?? null;
		if ($native === null || !$bound || $approved['monitor_disabled'] !== ($observed['health'] === 'unmonitored')) {
			$state = 'unavailable';
			$reason = 'The approved gateway, interface, or monitoring setting is unavailable.';
			$at = null;
		} elseif (($observed['source'] ?? null) !== null && $observed['source'] !== $native['source']) {
			$state = 'unavailable';
			$reason = 'The observed source differs from the current source on this interface.';
			$at = null;
		}
		$this->gateways[$id] = ['name'=>$detail['name'] ?? match ($id) {
			'wan4'=>'WAN default IPv4','wan6'=>'WAN default IPv6',default=>$id,
		},'description'=>$detail['description'] ?? '','role'=>$link['role'],'device'=>$link['device'],
			'address'=>GatewaySource::destination($link),'source'=>$native['source'] ?? null,'state'=>$state,'reason'=>$reason,'sampled_at'=>$at];
	}

	public function group(GatewayGroup $group,array $decision): void {
		$members = $states = $selectedStates = [];
		foreach ($group->members as $member) {
			$id = $member['gateway'];
			$state = $this->gateways[$id]['state'];
			$selected = in_array($id,$decision['members'],true);
			$members[] = ['gateway'=>$id,'tier'=>$member['tier'],'selected'=>$selected];
			$states[$state] = true;
			if ($selected) $selectedStates[$state] = true;
			$this->counts[$state === 'unmonitored' ? 'online' : $state]++;
		}
		// Preserve the tier evaluator's outcome when a permissive trigger selects a member reporting high loss.
		$state = match (true) {
			isset($selectedStates['online']) || isset($selectedStates['unmonitored'])=>'online',
			(bool)$selectedStates=>'degraded',
			count($states) === 1 && isset($states['down'])=>'down',
			isset($states['pending'])=>'pending', default=>'unavailable',
		};
		usort($members,static fn(array $a,array $b): int => $a['tier'] <=> $b['tier']);
		$this->groups[] = ['name'=>$group->name,'description'=>$group->description,'trigger'=>$group->trigger,
			'state'=>$state,'tier'=>$decision['tier'],'members'=>$members];
	}

	public function data(): array {
		return ['groups'=>$this->groups,'gateways'=>(object)$this->gateways,'counts'=>$this->counts];
	}
}
