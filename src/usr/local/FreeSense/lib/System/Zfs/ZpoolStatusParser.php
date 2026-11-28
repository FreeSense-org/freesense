<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Zfs;

/**
 * Reads the text of `zpool status -p <pool>`: the pool state, the status and action advice, the scan line (scrub or resilver: never,
 * running with its progress, finished with its errors and end time, canceled, paused), the error summary and the device tree with
 * its read, write and checksum counters. Pure; unknown lines are ignored rather than guessed at.
 */
final readonly class ZpoolStatusParser {
	public const array STATES = ['ONLINE', 'DEGRADED', 'FAULTED', 'OFFLINE', 'REMOVED', 'UNAVAIL', 'SUSPENDED', 'AVAIL', 'INUSE'];

	/**
	 * @return array{name:?string,state:?string,status:?string,action:?string,scan:?string,scrub:array<string,mixed>,errors:?string,
	 *   devices:list<array{name:string,state:string,read_errors:int,write_errors:int,checksum_errors:int,depth:int,note:?string}>}
	 */
	public function parse(string $text): array {
		$fields = [];
		$current = null;
		$devices = [];
		$inConfig = false;
		$base = null;
		foreach (preg_split('/\R/', $text) ?: [] as $line) {
			if (preg_match('/\A\s*(pool|state|status|action|see|scan|errors):\s?(.*)\z/', $line, $match) === 1 && !($inConfig && $match[1] !== 'errors')) {
				$current = $match[1];
				$fields[$current] = trim($match[2]);
				$inConfig = false;
				continue;
			}
			if (preg_match('/\A\s*config:\s*\z/', $line) === 1) {
				$current = null;
				continue;
			}
			if (preg_match('/\A(\s*)NAME\s+STATE\s+READ\s+WRITE\s+CKSUM/', $line, $match) === 1) {
				$inConfig = true;
				$base = strlen(str_replace("\t", '        ', $match[1]));
				continue;
			}
			if ($inConfig) {
				$expanded = str_replace("\t", '        ', $line);
				if (preg_match('/\A(\s*)(\S+)\s+([A-Z]+)\s+(\d+)\s+(\d+)\s+(\d+)(?:\s+(.*))?\z/', $expanded, $match) === 1 && in_array($match[3], self::STATES, true)) {
					$devices[] = ['name' => $match[2], 'state' => $match[3], 'read_errors' => (int)$match[4], 'write_errors' => (int)$match[5],
						'checksum_errors' => (int)$match[6], 'depth' => intdiv(max(0, strlen($match[1]) - (int)$base), 2),
						'note' => isset($match[7]) && trim($match[7]) !== '' ? trim($match[7]) : null];
				} elseif (preg_match('/\A\s*(\S+)\s+([A-Z]+)\s*\z/', $expanded, $match) === 1 && in_array($match[2], self::STATES, true)) {
					$devices[] = ['name' => $match[1], 'state' => $match[2], 'read_errors' => 0, 'write_errors' => 0, 'checksum_errors' => 0, 'depth' => 1, 'note' => null];
				}
				continue;
			}
			if ($current !== null && in_array($current, ['status', 'action', 'scan'], true) && trim($line) !== '') {
				$fields[$current] .= ($current === 'scan' ? "\n" : ' ') . trim($line);
			}
		}
		$scan = isset($fields['scan']) && $fields['scan'] !== '' ? $fields['scan'] : null;
		return ['name' => $fields['pool'] ?? null, 'state' => $fields['state'] ?? null, 'status' => $fields['status'] ?? null,
			'action' => $fields['action'] ?? null, 'scan' => $scan, 'scrub' => self::scrub($scan), 'errors' => $fields['errors'] ?? null, 'devices' => $devices];
	}

	/**
	 * The scan line as data: kind scrub or resilver (null when none ran), state none, running, paused, finished or canceled.
	 * @return array{kind:?string,state:string,percent:?float,errors:?int,endedAt:?int}
	 */
	public static function scrub(?string $scan): array {
		$none = ['kind' => null, 'state' => 'none', 'percent' => null, 'errors' => null, 'endedAt' => null];
		if ($scan === null || str_starts_with($scan, 'none requested')) {
			return $none;
		}
		$kind = preg_match('/\A(scrub|resilver)/', $scan, $match) === 1 ? $match[1] : null;
		if ($kind === null) {
			return $none;
		}
		$time = static function (string $text): ?int {
			$at = strtotime($text);
			return $at === false ? null : $at;
		};
		if (preg_match('/in progress since/', $scan) === 1) {
			$percent = preg_match('/([0-9]+(?:\.[0-9]+)?)% done/', $scan, $done) === 1 ? (float)$done[1] : null;
			return ['kind' => $kind, 'state' => 'running', 'percent' => $percent, 'errors' => null, 'endedAt' => null];
		}
		if (preg_match('/paused since/', $scan) === 1) {
			return ['kind' => $kind, 'state' => 'paused', 'percent' => null, 'errors' => null, 'endedAt' => null];
		}
		if (preg_match('/canceled on (.+)\z/', $scan, $match) === 1) {
			return ['kind' => $kind, 'state' => 'canceled', 'percent' => null, 'errors' => null, 'endedAt' => $time(trim($match[1]))];
		}
		if (preg_match('/with (\d+) errors on (.+)\z/', $scan, $match) === 1) {
			return ['kind' => $kind, 'state' => 'finished', 'percent' => 100.0, 'errors' => (int)$match[1], 'endedAt' => $time(trim($match[2]))];
		}
		return ['kind' => $kind, 'state' => 'unknown', 'percent' => null, 'errors' => null, 'endedAt' => null];
	}
}
