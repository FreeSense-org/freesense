<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

use Closure;
use FreeSense\System\AtomicTextFile;
use JsonException;

/**
 * The update state file, `/var/db/freesense/update/state.json` (root, mode 0600, replaced atomically under a lock). It lives in
 * /var/db, outside every boot environment, so a rollback keeps what the device has seen.
 *
 *   schema        freesense.update-state/v1
 *   trust         {version}                         highest trust metadata version accepted
 *   channels      {<channel>: {sequence}}           highest channel sequence seen: a lower one is refused
 *   last_check    {at, channel, current, offered, refusals, error, up_to_date, updater_too_old, rollback}
 *                 offered: null or {id, sequence, created, reboot_required, security, changes, layers{base,system,optional: digest}}
 *   applied       {release, created, at, layers}    the release that passed its first-boot health check
 *   trial         {boot_environment, release, created, layers, at}   staged for one boot, waiting for the health check
 *   last_failure  {at, release, reason}             a staged release that failed (install or first boot); cleared when a new trial starts
 *   failure_history  [{at, release, reason}]        the failures that a later trial replaced, newest first, at most HISTORY
 *
 * Dashboard and Settings pages read it; the check, the installer and the first-boot check write it.
 */
final readonly class UpdateState {
	public const string SCHEMA = 'freesense.update-state/v1';
	public const string FILE = '/var/db/freesense/update/state.json';
	private const int MAX_BYTES = 262144;
	public const int HISTORY = 10;

	public function __construct(private string $path = self::FILE, private AtomicTextFile $files = new AtomicTextFile()) {}

	/**
	 * @return array<string,mixed> the state; empty defaults when the file does not exist
	 * @throws UpdateRefused (state) when the file exists and cannot be read: the sequence floor must not silently reset
	 */
	public function read(): array {
		clearstatcache(true, $this->path);
		if (!file_exists($this->path)) {
			return self::empty();
		}
		$text = is_file($this->path) && !is_link($this->path) ? $this->files->read($this->path, self::MAX_BYTES) : null;
		try {
			$data = $text === null ? null : json_decode($text, true, 12, JSON_THROW_ON_ERROR);
		} catch (JsonException) {
			$data = null;
		}
		if (!is_array($data) || ($data['schema'] ?? null) !== self::SCHEMA) {
			throw new UpdateRefused('The update state cannot be read. Check /var/db/freesense/update.', UpdateRefused::STATE);
		}
		return $data + self::empty();
	}

	/** @return array<string,mixed> */
	private static function empty(): array {
		return ['schema' => self::SCHEMA, 'trust' => ['version' => 0], 'channels' => [], 'last_check' => null, 'applied' => null, 'trial' => null, 'last_failure' => null, 'failure_history' => []];
	}

	public function highestSequence(string $channel): int {
		$sequence = $this->read()['channels'][$channel]['sequence'] ?? 0;
		return is_int($sequence) ? $sequence : 0;
	}

	public function trustVersion(): int {
		$version = $this->read()['trust']['version'] ?? 0;
		return is_int($version) ? $version : 0;
	}

	/**
	 * Read, change and write the state under the lock.
	 * @param Closure(array<string,mixed>):array<string,mixed> $change
	 */
	public function update(Closure $change): void {
		$directory = dirname($this->path);
		if (!is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) {
			throw new UpdateRefused('The update state cannot be written.', UpdateRefused::STATE);
		}
		$lock = fopen($this->path . '.lock', 'c');
		if ($lock === false || !flock($lock, LOCK_EX)) {
			throw new UpdateRefused('The update state cannot be locked.', UpdateRefused::STATE);
		}
		try {
			$state = $change($this->read());
			$this->files->write($this->path, json_encode($state, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n", 0600);
		} finally {
			flock($lock, LOCK_UN);
			fclose($lock);
		}
	}

	/** Raise the highest sequence of a channel; it never goes down. */
	public function recordSequence(string $channel, int $sequence): void {
		$this->update(static function (array $state) use ($channel, $sequence): array {
			$state['channels'][$channel]['sequence'] = max($sequence, (int)($state['channels'][$channel]['sequence'] ?? 0));
			return $state;
		});
	}

	public function recordTrust(int $version): void {
		$this->update(static function (array $state) use ($version): array {
			$state['trust']['version'] = max($version, (int)($state['trust']['version'] ?? 0));
			return $state;
		});
	}

	/** @param array<string,mixed> $check */
	public function recordCheck(array $check): void {
		$this->update(static function (array $state) use ($check): array {
			$state['last_check'] = $check;
			return $state;
		});
	}

	/** @param array<string,mixed> $trial */
	public function recordTrial(array $trial): void {
		$this->update(static function (array $state) use ($trial): array {
			// A new trial makes the earlier failure history: the pages must not show it as the outcome of this one.
			if (is_array($state['last_failure'])) {
				$history = is_array($state['failure_history']) ? $state['failure_history'] : [];
				$state['failure_history'] = array_slice([$state['last_failure'], ...$history], 0, self::HISTORY);
				$state['last_failure'] = null;
			}
			$state['trial'] = $trial;
			return $state;
		});
	}

	/** The staged release in boot environment $environment passed its health check: it is the applied release now. Another environment is ignored. */
	public function confirmTrial(int $at, string $environment): void {
		$this->update(static function (array $state) use ($at, $environment): array {
			$trial = $state['trial'] ?? null;
			if (is_array($trial) && ($trial['boot_environment'] ?? null) === $environment) {
				$state['applied'] = ['release' => $trial['release'] ?? '', 'created' => $trial['created'] ?? 0, 'at' => $at, 'layers' => $trial['layers'] ?? []];
				$state['trial'] = null;
				$state['last_failure'] = null;
			}
			return $state;
		});
	}

	/** The release staged in boot environment $environment did not make it. The trial is over; the reason stays for the pages. */
	public function failTrial(int $at, string $reason, string $environment = ''): void {
		$this->update(static function (array $state) use ($at, $reason, $environment): array {
			$trial = $state['trial'] ?? null;
			if (is_array($trial) && ($environment === '' || ($trial['boot_environment'] ?? null) === $environment)) {
				$state['last_failure'] = ['at' => $at, 'release' => $trial['release'] ?? '', 'reason' => substr($reason, 0, 500)];
				$state['trial'] = null;
			}
			return $state;
		});
	}
}
