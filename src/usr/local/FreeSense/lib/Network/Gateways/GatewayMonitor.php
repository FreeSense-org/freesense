<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Gateways;

use FreeSense\Network\Routing\RoutingLinks;
use FreeSense\Network\Routing\StaticRouteReceipt;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\System\Misc\MiscSettings;
use InvalidArgumentException;
use RuntimeException;

/** Join approved gateway identities to recent local observations, without starting any probes on a read. */
final readonly class GatewayMonitor {
	public const string DIRECTORY = '/var/run/freesense-gateway-monitor';
	public function __construct(private ConfigurationStore $store, private string $directory = self::DIRECTORY) {}

	public function targets(DOMDocument $doc): array {
		$active = (new StaticRouteReceipt($this->store->directory))->read()['active'];
		$links = RoutingLinks::fromDocument($doc);
		$global = MiscSettings::gatewayMonitoring($doc);
		// A selected default gateway owns the system default route, so a built-in WAN gateway is then checked as on-link only.
		$selection = DefaultGatewaySelection::read($doc);
		$targets = [];
		foreach ([...array_values($links->defaults), ...$active['definitions']['gateways']] as $gateway) {
			$id = $gateway['id'];
			$builtin = isset($links->defaults[$id]);
			$disabled = !$gateway['enabled'] || ($gateway['monitor_disabled'] ?? false);
			$binding = $unresolved = null;
			if ($gateway['enabled']) {
				try {
					$current = $links->gateway($gateway);
					if (DynamicGateway::isDynamic($current) && !DynamicGateway::resolved($current)) $unresolved = $current;
					elseif ($builtin || $current === ($active['gateways'][$id] ?? null)) $binding = $current;
				} catch (InvalidArgumentException) {
					// An assigned interface can be removed while its saved gateway is still under review.
				}
			}
			$targets[$id] = [
				'id'=>$id, 'name'=>$gateway['name'], 'description'=>$gateway['description'] ?? '',
				'default'=>$builtin, 'role'=>$gateway['role'], 'device'=>$disabled ? null : ($binding['device'] ?? null),
				'family'=>str_contains($gateway['address'], ':') ? 6 : 4, 'gateway'=>$gateway['address'],
				'monitor'=>GatewayMonitorSettings::target($gateway), 'settings'=>GatewayMonitorSettings::effective($gateway),
				'force_down'=>$gateway['force_down'] ?? false, 'action_disable'=>$gateway['action_disable'] ?? false,
				'host_route'=>isset($gateway['monitor']) && !($gateway['dpinger_dont_add_static_route'] ?? false) && !$global['dpinger_dont_add_static_routes'],
				'kill_states'=>GatewayDownStates::mode($gateway['gw_down_kill_states'] ?? '', $global['gw_down_kill_states']),
				'verify_default'=>$builtin && $gateway['role'] === 'wan' && !($gateway['dynamic'] ?? false)
					&& $selection[DefaultGatewaySelection::KEYS[str_contains($gateway['address'], ':') ? 6 : 4]] === '',
				'unresolved'=>$unresolved,
				'disabled'=>$disabled, 'binding'=>$disabled ? null : $binding, 'historyBinding'=>$binding,
			];
		}
		return $targets;
	}

	public static function identity(array $binding): string {
		return hash('sha256', json_encode($binding, JSON_THROW_ON_ERROR));
	}

	public static function metrics(?array $values, string $state = 'unavailable', array $settings = GatewayMonitorSettings::DEFAULTS): array {
		$reading = self::reading($values,$state,$settings);
		unset($reading['health']);
		return $reading;
	}

	private static function reading(?array $values, string $state = 'unavailable', array $settings = GatewayMonitorSettings::DEFAULTS): array {
		$health = 'unavailable';
		$reason = match ($state) {
			'disabled'=>'Gateway monitoring is disabled.', 'pending'=>'Waiting for echo measurements.',
			default=>'No recent measurement for the approved interface and gateway.',
		};
		$avg = $sd = $loss = null;
		if ($values !== null && array_is_list($values) && count($values) === 3
			&& array_all($values, static fn(mixed $v): bool => is_int($v) && $v >= 0)
			&& max($values[0],$values[1]) <= 120000000 && $values[2] <= 100) {
			if ($values === [0,0,0]) return self::reading(null,'pending',$settings);
			[$us,$variation,$loss] = $values;
			$avg = $loss === 100 ? null : $us / 1000;
			$sd = $loss === 100 ? null : $variation / 1000;
			[$state,$reason,$health] = match (true) {
				$avg > $settings['latencyhigh']=>['down','High latency.','high_latency'], $loss > $settings['losshigh']=>['down','High packet loss.','high_loss'],
				$avg > $settings['latencylow']=>['degraded','Elevated latency.','warning'], $loss > $settings['losslow']=>['degraded','Packet loss.','warning'],
				default=>['online','Echo replies received.','healthy'],
			};
		}
		return ['state'=>$state, 'reason'=>$reason, 'latency_ms'=>$avg, 'deviation_ms'=>$sd, 'loss_percent'=>$loss,'health'=>$health];
	}

	private function heartbeat(int $now): array {
		try {
			$data = PrivateFile::read($this->directory.'/sample.json',32768);
			if ($data === null) return ['state'=>'absent','sample'=>null];
			$sample = json_decode($data,true,8);
		} catch (RuntimeException) {
			return ['state'=>'unavailable','sample'=>null];
		}
		$time = $sample['at'] ?? null;
		if (!is_int($time) || $time < 0 || $time > $now || !is_array($sample['entries'] ?? null)) return ['state'=>'unavailable','sample'=>null];
		return ['state'=>$now - $time > 8 ? 'stale' : 'fresh','sample'=>$sample];
	}

	/** Stable selectors for the archive. A disabled monitor retains its approved history with a gap. */
	public function historyInputs(DOMDocument $doc, int $now): array {
		$inputs = $this->boundReadings($doc,$now);
		foreach ($inputs as &$input) unset($input['health'],$input['detail'],$input['awaiting']);
		return $inputs;
	}

	/** An unmonitored gateway qualifies only when monitoring was explicitly disabled on its confirmed binding. */
	/**
	 * With `$awaiting`, a monitored gateway the monitor has not reported on yet (after boot, or a new next hop) has the
	 * health `pending` instead of `unavailable`, for firewall rules, which must not leave by the default route meanwhile.
	 */
	public function groupInputs(DOMDocument $doc, int $now, bool $withSource = false, bool $detailed = false, bool $awaiting = false): array {
		$result = [];
		foreach ($this->boundReadings($doc,$now) as $id=>$input) {
			$pending = $awaiting && $input['awaiting'] && in_array($input['health'],['unavailable','warning'],true);
			$result[$id] = ['binding'=>$input['binding'],'health'=>$pending ? 'pending' : $input['health']];
			if ($withSource) $result[$id]['source'] = $input['source'];
			if ($detailed) $result[$id]['detail'] = $input['detail'];
		}
		return $result;
	}

	private function boundReadings(DOMDocument $doc, int $now): array {
		$heartbeat = $this->heartbeat($now);
		$sample = $heartbeat['sample'];
		$inputs = [];
		$targets = $this->targets($doc);
		foreach ($targets as $id=>$target) {
			$link = $target['historyBinding'];
			if ($link === null) continue;
			$key = self::identity($link);
			$entry = $sample['entries'][$id] ?? null;
			$state = $target['disabled'] ? 'unmonitored' : ($heartbeat['state'] === 'unavailable' ? 'unavailable' : 'absent');
			$reason = match ($state) {
				'unmonitored'=>'Monitoring is disabled on the approved gateway.',
				'absent'=>'No observation for this gateway.',
				default=>'The gateway observer is unavailable.',
			};
			$inputs[$id] = ['name'=>$target['name'],'binding'=>$key,'source'=>null,'metrics'=>null,
				'health'=>$target['disabled'] ? 'unmonitored' : 'unavailable',
				'awaiting'=>!$target['disabled'] && $heartbeat['state'] === 'absent','detail'=>[
					'name'=>$target['name'],'description'=>$target['description'],'state'=>$state,'reason'=>$reason,'sampled_at'=>null,
				]];
			if ($target['disabled'] || $entry === null) continue;
			$detail = &$inputs[$id]['detail'];
			$detail['state'] = 'unavailable';
			$detail['reason'] = 'The observation differs from the approved gateway or source.';
			// A measurement of the former next hop says nothing about this one: the monitor restarts its probe.
			$inputs[$id]['awaiting'] = $heartbeat['state'] === 'fresh' && ($entry['key'] ?? null) !== $key;
			if (($entry['key'] ?? null) !== $key || !is_string($entry['source'] ?? null)) continue;
			$source = $entry['source'];
			if (!GatewaySource::acceptsSource($link,$source)) continue;
			$detail['sampled_at'] = $sample['at'];
			if ($heartbeat['state'] === 'stale') {
				$detail['state'] = 'stale';
				$detail['reason'] = 'The last observation is older than eight seconds.';
				continue;
			}
			$inputs[$id]['source'] = $source;
			$metrics = self::reading(is_array($entry['metrics'] ?? null) ? $entry['metrics'] : null,
				($entry['pending'] ?? false) === true ? 'pending' : 'unavailable', $target['settings']);
			$detail['state'] = $metrics['state'];
			$detail['reason'] = $metrics['reason'];
			$inputs[$id]['health'] = $metrics['health'];
			$inputs[$id]['awaiting'] = $metrics['state'] === 'pending';
			if ($metrics['loss_percent'] !== null) $inputs[$id]['metrics'] = [$metrics['latency_ms'],$metrics['deviation_ms'],$metrics['loss_percent']];
		}
		foreach ($inputs as $id=>&$input) {
			$target = $targets[$id];
			if ($target['force_down']) {
				// The administrator's decision wins over every measurement.
				$input['health'] = 'forced_down';
				$input['detail']['state'] = 'down';
				$input['detail']['reason'] = 'The gateway is marked down.';
			} elseif ($target['action_disable'] && in_array($input['health'],['high_loss','high_latency','unavailable'],true)) {
				// Events are still measured, but this gateway is always considered up.
				$input['health'] = 'warning';
			}
		}
		unset($input);
		return $inputs;
	}

	public function status(DOMDocument $doc): array {
		$targets = $this->targets($doc);
		$heartbeat = $this->heartbeat(time());
		$sample = $heartbeat['state'] === 'fresh' ? $heartbeat['sample'] : null;
		$time = $sample['at'] ?? null;
		$rows = [];
		foreach ($targets as $id=>$target) {
			$binding = $target['binding'];
			$entry = $sample['entries'][$id] ?? null;
			$metrics = self::metrics(null, $target['disabled'] ? 'disabled' : 'unavailable', $target['settings']);
			if ($time !== null && $binding !== null && is_array($entry) && ($entry['key'] ?? null) === self::identity($binding)) {
				$metrics = self::metrics(is_array($entry['metrics'] ?? null) ? $entry['metrics'] : null,
					($entry['pending'] ?? false) === true ? 'pending' : 'unavailable', $target['settings']);
			}
			if ($target['force_down'] && !$target['disabled']) {
				$metrics['state'] = 'down';
				$metrics['reason'] = 'The gateway is marked down.';
			} elseif ($target['action_disable'] && in_array($metrics['state'],['down','degraded'],true)) {
				$metrics['reason'] .= ' No action is taken on this gateway.';
			}
			unset($target['disabled'], $target['binding'], $target['historyBinding'], $target['settings'], $target['host_route'], $target['kill_states'], $target['verify_default'],
				$target['unresolved']);
			$rows[] = $target + $metrics;
		}
		return ['gateways'=>$rows,'sampled_at'=>$time];
	}
}
