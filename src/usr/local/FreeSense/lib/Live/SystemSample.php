<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Live;

use FreeSense\System\Native\PfFacts;
use FreeSense\System\Native\SystemFacts;
use FreeSense\System\SystemStatus;
use RuntimeException;

/**
 * The live 'system' message: CPU percentages from tick deltas between two consecutive samples of this process, plus
 * load, memory, swap, pf states and mbuf clusters. Every unavailable reading is null.
 */
final class SystemSample {
	private const int MAX_AGE = 30;
	private const int LIMIT_AGE = 60;
	private ?array $ticks = null;
	private int $ticksAt = 0;
	private ?int $stateLimit = null;
	private int $limitAt = 0;

	public function __construct(private readonly SystemStatus $status, private readonly SystemFacts $facts,
		private readonly ?PfFacts $pf = null) {}

	/** @return list<int>|null Flat user,nice,system,interrupt,idle tick groups, one per core. */
	public static function ticks(mixed $raw): ?array {
		if (!is_array($raw) || $raw === [] || !array_is_list($raw) || count($raw) % 5 !== 0 || count($raw) > 5120) {
			return null;
		}
		foreach ($raw as $value) {
			if (!is_int($value) || $value < 0) {
				return null;
			}
		}
		return $raw;
	}

	/**
	 * Percentages since $before. Null for the first sample, a different core count, a counter that went backwards
	 * (wrap or reboot) or no elapsed ticks.
	 * @return array{user:float,nice:float,system:float,interrupt:float,idle:float,cores:list<float>}|null
	 */
	public static function cpu(array $now, ?array $before): ?array {
		if ($before === null || count($before) !== count($now)) {
			return null;
		}
		$sum = [0, 0, 0, 0, 0];
		$cores = [];
		$delta = [];
		foreach ($now as $index => $value) {
			if ($value < $before[$index]) {
				return null;
			}
			$kind = $index % 5;
			$delta[$kind] = $value - $before[$index];
			$sum[$kind] += $delta[$kind];
			if ($kind === 4) {
				$busy = array_sum($delta);
				$cores[] = $busy > 0 ? round(100 * ($busy - $delta[4]) / $busy, 1) : 0.0;
			}
		}
		$total = array_sum($sum);
		if ($total === 0) {
			return null;
		}
		$share = static fn (int $part): float => round(100 * $part / $total, 1);
		return ['user' => $share($sum[0]), 'nice' => $share($sum[1]), 'system' => $share($sum[2]),
			'interrupt' => $share($sum[3]), 'idle' => $share($sum[4]), 'cores' => $cores];
	}

	public function collect(int $now): array {
		$ticks = self::ticks($this->facts->sysctlOrNull('kern.cp_times'));
		$before = $this->ticks !== null && $now > $this->ticksAt && $now - $this->ticksAt <= self::MAX_AGE ? $this->ticks : null;
		$cpu = $ticks === null ? null : self::cpu($ticks, $before);
		$this->ticks = $ticks;
		$this->ticksAt = $now;
		try {
			$resources = $this->status->resources();
		} catch (RuntimeException) {
			$resources = ['memory' => null, 'swap' => null, 'load' => null];
		}
		return ['at' => $now, 'cpu' => $cpu, 'load' => $resources['load'], 'memory' => $resources['memory'],
			'swap' => $resources['swap'], 'states' => $this->states($now), 'mbufs' => $this->mbufs()];
	}

	private function states(int $now): ?array {
		if ($this->pf === null) {
			return null;
		}
		try {
			$count = $this->pf->pfStatus()['states'] ?? null;
			if ($this->stateLimit === null || $now - $this->limitAt >= self::LIMIT_AGE || $now < $this->limitAt) {
				$this->limitAt = $now;
				$this->stateLimit = null;
				foreach ($this->pf->pfLimits() as $row) {
					if ($row['name'] === 'states') {
						$this->stateLimit = $row['limit'];
					}
				}
			}
		} catch (RuntimeException) {
			return null;
		}
		return is_int($count) && $count >= 0 ? ['count' => $count, 'limit' => $this->stateLimit] : null;
	}

	private function mbufs(): ?array {
		$current = $this->facts->sysctlOrNull('vm.uma.mbuf_cluster.stats.current');
		$limit = $this->facts->sysctlOrNull('kern.ipc.nmbclusters');
		return is_int($current) && $current >= 0 ? ['clusters' => $current, 'limit' => is_int($limit) ? $limit : null] : null;
	}
}
