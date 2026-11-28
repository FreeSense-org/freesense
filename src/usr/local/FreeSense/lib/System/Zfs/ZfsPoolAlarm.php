<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Zfs;

use FreeSense\Notifications\Dispatcher;
use FreeSense\Notifications\Severity;
use JsonException;
use RuntimeException;

/**
 * Announces ZFS pool trouble in the bell and on the notification channels: a pool that leaves ONLINE (DEGRADED a warning; FAULTED,
 * UNAVAIL or SUSPENDED critical), a pool that is ONLINE again, new read, write or checksum errors, and a scrub that found errors.
 * It remembers what it last saw per pool, so a state that persists is announced once and the first reading only sets the baseline
 * for errors (a pool that is already degraded at the first reading is announced).
 */
final readonly class ZfsPoolAlarm {
	public const string STATE_FILE = '/var/db/freesense/zfs-alarm.json';
	public const string PAGE = '/dashboard';
	private const array CRITICAL = ['FAULTED', 'UNAVAIL', 'SUSPENDED'];

	public function __construct(private Dispatcher $dispatcher, private string $stateFile = self::STATE_FILE) {}

	/**
	 * @param list<array<string,mixed>> $pools the reading of ZfsPools::pools()
	 * @return list<string> the notices raised, as "pool:event"
	 */
	public function observe(array $pools): array {
		$before = $this->load();
		$after = [];
		$raised = [];
		foreach ($pools as $pool) {
			$name = (string)$pool['name'];
			$health = (string)$pool['health'];
			$errors = (int)$pool['device_errors'];
			$scrubEnd = $pool['scrub']['state'] === 'finished' && $pool['scrub']['kind'] === 'scrub' ? (int)$pool['scrub']['endedAt'] : 0;
			$old = $before[$name] ?? null;
			$after[$name] = ['health' => $health, 'errors' => $errors, 'scrub' => $scrubEnd];
			$wasHealth = $old['health'] ?? 'ONLINE';
			if ($health !== $wasHealth) {
				if ($health === 'ONLINE') {
					$this->send(Severity::Info, "ZFS pool $name is ONLINE again", "The ZFS pool $name reports ONLINE again. All its devices work.");
					$raised[] = "$name:online";
				} else {
					$detail = trim((string)($pool['status'] ?? '') . ' ' . (string)($pool['action'] ?? ''));
					$this->send(in_array($health, self::CRITICAL, true) ? Severity::Critical : Severity::Warning, "ZFS pool $name is $health",
						"The ZFS pool $name reports $health." . ($detail !== '' ? ' ' . $detail : '') . ' Devices: ' . self::devices($pool) . '.');
					$raised[] = "$name:" . strtolower($health);
				}
			}
			if ($old !== null && $errors > (int)$old['errors']) {
				$this->send(Severity::Warning, "ZFS pool $name has new device errors",
					"The devices of ZFS pool $name report " . ($errors - (int)$old['errors']) . " new read, write or checksum errors ($errors in total). Devices: " . self::devices($pool) . '.');
				$raised[] = "$name:errors";
			}
			if ($old !== null && $scrubEnd > 0 && $scrubEnd !== (int)($old['scrub'] ?? 0) && (int)$pool['scrub']['errors'] > 0) {
				$this->send(Severity::Warning, "Scrub of ZFS pool $name found errors",
					'The last scrub of ZFS pool ' . $name . ' ended with ' . (int)$pool['scrub']['errors'] . ' errors. '
					. (string)($pool['errors'] ?? ''));
				$raised[] = "$name:scrub";
			}
		}
		if ($after !== $before) {
			$this->save($after);
		}
		return $raised;
	}

	/** @param array<string,mixed> $pool */
	private static function devices(array $pool): string {
		$parts = [];
		foreach ($pool['devices'] as $device) {
			if ($device['depth'] > 0) {
				$parts[] = $device['name'] . ' ' . $device['state'];
			}
		}
		return $parts === [] ? 'none listed' : implode(', ', $parts);
	}

	private function send(Severity $severity, string $subject, string $body): void {
		$this->dispatcher->send($severity, $subject, $body, 'zfs', self::PAGE);
	}

	/** @return array<string,array{health:string,errors:int,scrub:int}> */
	private function load(): array {
		$text = @file_get_contents($this->stateFile, false, null, 0, 65536);
		try {
			$data = $text === false ? [] : json_decode($text, true, 4, JSON_THROW_ON_ERROR);
		} catch (JsonException) {
			return [];
		}
		$state = [];
		foreach (is_array($data) ? $data : [] as $name => $entry) {
			if (is_string($name) && is_array($entry) && is_string($entry['health'] ?? null) && is_int($entry['errors'] ?? null) && is_int($entry['scrub'] ?? null)) {
				$state[$name] = ['health' => $entry['health'], 'errors' => $entry['errors'], 'scrub' => $entry['scrub']];
			}
		}
		return $state;
	}

	private function save(array $state): void {
		$directory = dirname($this->stateFile);
		if (!is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) throw new RuntimeException('Cannot create the ZFS alarm directory.');
		$temporary = $directory . '/.zfsalarm-' . bin2hex(random_bytes(6));
		if (file_put_contents($temporary, json_encode($state, JSON_THROW_ON_ERROR), LOCK_EX) === false || !chmod($temporary, 0600) || !rename($temporary, $this->stateFile)) {
			@unlink($temporary);
			throw new RuntimeException('Cannot save the ZFS alarm state.');
		}
	}
}
