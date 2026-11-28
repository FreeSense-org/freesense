<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Zfs;

use Closure;
use FreeSense\System\CommandOutput;
use RuntimeException;

/**
 * File system and swap usage for the dashboard Storage widget, as 1.2's status read gave it: `df -kPT` for UFS, ZFS, MSDOS, tmpfs
 * and cd9660 file systems (device, type, total and used bytes, mount point) and `swapinfo -k` (total and used bytes).
 */
final readonly class StorageUsage {
	public const string DF = '/bin/df';
	public const string SWAPINFO = '/usr/sbin/swapinfo';

	/** @param Closure(list<string>,int):CommandOutput $command */
	public function __construct(private Closure $command) {}

	public static function standard(): self {
		return new self(CommandOutput::read(...));
	}

	/** @return array{disks:list<array{device:string,type:string,total_bytes:int,used_bytes:int,mount:string}>,swap:?array{total_bytes:int,used_bytes:int}} */
	public function read(): array {
		return ['disks' => self::parseDf($this->text([self::DF, '-kPT', '-t', 'ufs,zfs,msdosfs,tmpfs,cd9660']) ?? ''),
			'swap' => self::parseSwapinfo($this->text([self::SWAPINFO, '-k']) ?? '')];
	}

	/** @return list<array{device:string,type:string,total_bytes:int,used_bytes:int,mount:string}> */
	public static function parseDf(string $text): array {
		$out = [];
		foreach (preg_split('/\R/', trim($text)) ?: [] as $index => $line) {
			if ($index === 0 || trim($line) === '') {
				continue;
			}
			$f = preg_split('/\s+/', trim($line), 7);
			if ($f === false || count($f) < 7 || !ctype_digit($f[2]) || !ctype_digit($f[3]) || !str_starts_with($f[6], '/') || preg_match('/[\x00-\x1f]/', $line) === 1) {
				continue;
			}
			$out[] = ['device' => $f[0], 'type' => $f[1], 'total_bytes' => (int)$f[2] * 1024, 'used_bytes' => (int)$f[3] * 1024, 'mount' => $f[6]];
		}
		return $out;
	}

	/** @return ?array{total_bytes:int,used_bytes:int} null without swap */
	public static function parseSwapinfo(string $text): ?array {
		$total = 0;
		$used = 0;
		foreach (preg_split('/\R/', trim($text)) ?: [] as $index => $line) {
			$f = preg_split('/\s+/', trim($line));
			if ($index === 0 || $f === false || count($f) < 4 || !ctype_digit($f[1]) || !ctype_digit($f[2])) {
				continue;
			}
			if ($f[0] === 'Total') {
				return ['total_bytes' => (int)$f[1] * 1024, 'used_bytes' => (int)$f[2] * 1024];
			}
			$total += (int)$f[1];
			$used += (int)$f[2];
		}
		return $total > 0 ? ['total_bytes' => $total * 1024, 'used_bytes' => $used * 1024] : null;
	}

	/** @param list<string> $argv */
	private function text(array $argv): ?string {
		try {
			$result = ($this->command)($argv, 262144);
		} catch (RuntimeException) {
			return null;
		}
		return $result->exitCode === 0 ? $result->stdout : null;
	}
}
