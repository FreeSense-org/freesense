<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Zfs;

use Closure;
use DomainException;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/**
 * The owner of the ZFS pool status: `zpool list` and `zpool status` per pool in the shape 1.2's freesense-zfs-status printed (name,
 * size, allocated, free, fragmentation, health, capacity_percent, scan, errors, devices with their error counters) plus the scrub
 * state as data, and the scrub action (now, or when the last one is older than the scrub interval). Fixed argument vectors only.
 */
final readonly class ZfsPools {
	public const string ZPOOL = '/sbin/zpool';
	/** A pool is scrubbed again when its last scrub ended this long ago (FreeBSD's periodic default threshold). */
	public const int SCRUB_INTERVAL_DAYS = 35;
	private const string POOL_NAME = '/\A[A-Za-z][A-Za-z0-9_.:-]{0,254}\z/';

	/**
	 * @param Closure(list<string>,int):CommandOutput $command
	 * @param Closure():int $clock
	 */
	public function __construct(private Closure $command, private ZpoolStatusParser $parser = new ZpoolStatusParser(), private ?Closure $clock = null) {}

	public static function standard(): self {
		return new self(CommandOutput::read(...));
	}

	/**
	 * @return list<array<string,mixed>>|null null when ZFS is not in use (zpool missing or no pool imported)
	 */
	public function pools(): ?array {
		$list = $this->read([self::ZPOOL, 'list', '-Hp', '-o', 'name,size,alloc,free,frag,health']);
		if ($list === null || trim($list) === '') {
			return null;
		}
		$pools = [];
		foreach (preg_split('/\R/', trim($list)) ?: [] as $row) {
			$f = explode("\t", $row);
			if (count($f) !== 6 || preg_match(self::POOL_NAME, $f[0]) !== 1 || !ctype_digit($f[1]) || !ctype_digit($f[2]) || !ctype_digit($f[3])) {
				continue;
			}
			$size = (int)$f[1];
			$status = $this->parser->parse($this->read([self::ZPOOL, 'status', '-p', $f[0]]) ?? '');
			$errors = 0;
			foreach ($status['devices'] as $device) {
				$errors += $device['read_errors'] + $device['write_errors'] + $device['checksum_errors'];
			}
			$pools[] = ['name' => $f[0], 'size' => $size, 'allocated' => (int)$f[2], 'free' => (int)$f[3],
				'fragmentation' => ctype_digit($f[4]) ? (int)$f[4] : null, 'health' => preg_match('/\A[A-Z]{1,16}\z/', $f[5]) === 1 ? $f[5] : 'UNKNOWN',
				'capacity_percent' => $size > 0 ? round((int)$f[2] / $size * 100, 1) : 0, 'status' => $status['status'], 'action' => $status['action'],
				'scan' => $status['scan'], 'scrub' => $status['scrub'], 'errors' => $status['errors'], 'device_errors' => $errors, 'devices' => $status['devices']];
		}
		return $pools;
	}

	/**
	 * Start a scrub of one pool now.
	 * @throws InvalidField|DomainException|RuntimeException
	 */
	public function scrub(string $pool): void {
		$found = $this->find($pool);
		if ($found['scrub']['state'] === 'running') {
			throw new DomainException($found['scrub']['kind'] === 'resilver' ? 'The pool is resilvering. Scrub it when that has finished.' : 'A scrub of this pool is already running.');
		}
		if (in_array($found['health'], ['FAULTED', 'UNAVAIL', 'SUSPENDED'], true)) {
			throw new DomainException('The pool is ' . $found['health'] . ' and cannot be scrubbed.');
		}
		$result = $this->run([self::ZPOOL, 'scrub', $pool]);
		if ($result?->exitCode !== 0) {
			throw new RuntimeException('The scrub could not be started.');
		}
	}

	/**
	 * The periodic job: scrub every pool whose last scrub ended more than SCRUB_INTERVAL_DAYS ago, or that was never scrubbed.
	 * @return list<string> the pools a scrub was started for
	 */
	public function scrubDue(): array {
		$now = $this->clock === null ? time() : ($this->clock)();
		$started = [];
		foreach ($this->pools() ?? [] as $pool) {
			$scrub = $pool['scrub'];
			$last = $scrub['kind'] === 'scrub' && $scrub['state'] === 'finished' ? $scrub['endedAt'] : null;
			if ($scrub['state'] === 'running' || $scrub['state'] === 'paused' || ($last !== null && $now - $last < self::SCRUB_INTERVAL_DAYS * 86400)
				|| !in_array($pool['health'], ['ONLINE', 'DEGRADED'], true)) {
				continue;
			}
			if ($this->run([self::ZPOOL, 'scrub', $pool['name']])?->exitCode === 0) {
				$started[] = $pool['name'];
			}
		}
		return $started;
	}

	/** @return array<string,mixed> */
	private function find(string $pool): array {
		if (preg_match(self::POOL_NAME, $pool) !== 1) {
			throw new InvalidField('pool', 'Choose a pool.');
		}
		foreach ($this->pools() ?? throw new DomainException('This system does not use ZFS.') as $each) {
			if ($each['name'] === $pool) {
				return $each;
			}
		}
		throw new InvalidField('pool', 'That pool does not exist.');
	}

	/** @param list<string> $argv */
	private function read(array $argv): ?string {
		$result = $this->run($argv);
		return $result !== null && $result->exitCode === 0 ? $result->stdout : null;
	}

	/** @param list<string> $argv */
	private function run(array $argv): ?CommandOutput {
		try {
			return ($this->command)($argv, 262144);
		} catch (RuntimeException) {
			return null;
		}
	}
}
