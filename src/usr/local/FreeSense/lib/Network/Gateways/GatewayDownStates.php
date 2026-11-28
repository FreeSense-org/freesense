<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Gateways;

use FreeSense\Firewall\Activation\Pfctl;
use RuntimeException;

/**
 * State killing when the gateway monitor declares a gateway down (`gw_down_kill_states`, global in System > Advanced >
 * Miscellaneous and per gateway), after the pinned `filter_delete_states_for_down_gateways`:
 * - a gateway uses its own choice (`none`, `down`) or, when it has none, the global one (`none`, `down`, `all`);
 * - `down` kills the states whose route-to or reply-to gateway is the down gateway (`pfctl -M -k gateway -k <address>`);
 * - global `all` flushes the whole state table once when any gateway with killing enabled goes down;
 * - never for a gateway with monitoring disabled, with the monitoring action disabled, or marked down by the administrator.
 * Only a measured down (high loss or high latency) counts. The pinned code repeated the kill on every filter reload while a
 * gateway stayed down; here it runs once per transition into down, and again only after the gateway was seen up.
 */
final class GatewayDownStates {
	/** Health values of GatewayMonitor::groupInputs that mean a measured down. */
	public const array DOWN = ['high_loss', 'high_latency'];
	/** @var array<string,true> gateways handled while they stay down */
	private array $handled = [];

	public function __construct(private readonly Pfctl $pfctl = new Pfctl()) {}

	/** The effective mode of one gateway: its own choice, or the global one when it has none. */
	public static function mode(string $own, string $global): string {
		return $own === '' ? $global : $own;
	}

	/**
	 * Pure decision for one observation.
	 * @param array<string,array> $targets GatewayMonitor::targets
	 * @param array<string,array> $inputs GatewayMonitor::groupInputs
	 * @param array<string,true> $handled gateways already handled while down
	 * @return array{flush:bool,kill:list<string>,handled:array<string,true>}
	 */
	public static function plan(array $targets, array $inputs, array $handled): array {
		$down = [];
		foreach ($targets as $id=>$target) {
			if ($target['disabled'] || $target['action_disable'] || $target['force_down'] || $target['kill_states'] === 'none') continue;
			if (in_array($inputs[$id]['health'] ?? null, self::DOWN, true)) $down[$id] = $target;
		}
		$new = array_diff_key($down, $handled);
		$flush = array_any($new, static fn(array $target): bool => $target['kill_states'] === 'all');
		$kill = [];
		if (!$flush) {
			foreach ($new as $target) {
				if (!in_array($target['gateway'], $kill, true)) $kill[] = $target['gateway'];
			}
		}
		return ['flush'=>$flush, 'kill'=>$kill, 'handled'=>array_fill_keys(array_keys($down), true)];
	}

	/**
	 * Run the native kills for this observation. A refused kill is retried on the next observation; returns the actions taken.
	 * @return array{flush:bool,kill:list<string>}
	 */
	public function observe(array $targets, array $inputs): array {
		$plan = self::plan($targets, $inputs, $this->handled);
		$done = ['flush'=>false, 'kill'=>[]];
		$failed = false;
		try {
			if ($plan['flush']) {
				$this->pfctl->flushStates();
				$done['flush'] = true;
			}
			foreach ($plan['kill'] as $gateway) {
				$this->pfctl->killGatewayStates($gateway);
				$done['kill'][] = $gateway;
			}
		} catch (RuntimeException|\InvalidArgumentException) {
			$failed = true;
		}
		// A gateway that came back up is forgotten, so its next failure kills again; a failed kill stays pending.
		$this->handled = $failed ? array_intersect_key($this->handled, $plan['handled']) : $plan['handled'];
		return $done;
	}
}
