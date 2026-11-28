<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use FreeSense\Config\PrivateFile;

/** Share adjacent FreeBSD CPU tick observations across readers without waiting inside a request. */
final readonly class CpuUsage {
	public function __construct(private string $directory) {}

	private static function ticks(string $text): array {
		$fields = preg_split('/\s+/', trim($text), -1, PREG_SPLIT_NO_EMPTY);
		if (!$fields || count($fields) > 5120 || count($fields) % 5 !== 0) return [];
		foreach ($fields as &$value) {
			if (!preg_match('/\A[0-9]{1,16}\z/', $value)) return [];
			$value = (int)$value;
		}
		return $fields;
	}

	private static function percent(array $ticks): ?float {
		$total = array_sum($ticks);
		return $total > 0 ? round(100 * ($total - $ticks[4]) / $total, 1) : null;
	}

	private static function difference(array $current, array $previous): ?array {
		if (!$current || count($current) % 5 !== 0 || count($current) > 5120 || count($current) !== count($previous)
			|| !array_is_list($current) || !array_is_list($previous)) return null;
		$total = [0,0,0,0,0];
		$deltas = [];
		$cores = [];
		foreach ($current as $index => $value) {
			if (!is_int($value) || !is_int($previous[$index]) || $previous[$index] < 0 || $value < $previous[$index]) return null;
			$kind = $index % 5;
			$deltas[$kind] = $value - $previous[$index];
			$total[$kind] += $deltas[$kind];
			if ($kind === 4) $cores[] = self::percent($deltas);
		}
		$sum = array_sum($total);
		if ($sum === 0) return null;
		return ['usage'=>self::percent($total), 'user'=>round(100*($total[0]+$total[1])/$sum,1),
			'system'=>round(100*$total[2]/$sum,1), 'interrupt'=>round(100*$total[3]/$sum,1), 'cores'=>$cores];
	}

	public function observe(string $text, string $boot, int $now): ?array {
		$ticks = self::ticks($text);
		if (!$ticks || !KernelBoot::valid($boot)) return null;
		$state = new PrivateServiceState($this->directory);
		return $state->exclusive(function () use ($ticks,$boot,$now): ?array {
			$file = $this->directory . '/cpu.json';
			$bytes = PrivateFile::read($file, 262144);
			$last = $bytes === null ? null : json_decode($bytes, true, 6);
			$base = [];
			if (is_array($last) && ($last['boot'] ?? null) === $boot && is_int($last['at'] ?? null) && is_array($last['ticks'] ?? null)) {
				if ($now === $last['at']) return is_array($last['base'] ?? null) ? self::difference($last['ticks'],$last['base']) : null;
				if ($now > $last['at'] && $now - $last['at'] <= 30) $base = $last['ticks'];
			}
			$usage = self::difference($ticks,$base);
			PrivateFile::replace($file,json_encode(['boot'=>$boot,'at'=>$now,'ticks'=>$ticks,'base'=>$usage === null ? [] : $base],JSON_THROW_ON_ERROR));
			return $usage;
		});
	}
}
