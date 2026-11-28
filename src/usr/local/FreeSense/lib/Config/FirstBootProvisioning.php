<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config;

use FreeSense\Fleet\FactorySeed;
use FreeSense\Network\Interfaces\LanAssignment;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use RuntimeException;

/* Consume a private, installer-created handoff. The Fleet agent can later claim its seed. */
final readonly class FirstBootProvisioning {
	public function __construct(private string $directory, private ConfigurationStore $store, private SnapshotCollector $collector,
		private ?\Closure $accounts = null) {}

	/** Return operator-visible state after checking the actual private seed. */
	public static function status(string $directory): ?string {
		if (class_exists(\FreeSense\Packages\Fleet\Status::class)) {
			$summary = \FreeSense\Packages\Fleet\Status::consoleSummary($directory);
			if ($summary !== null) return $summary;
		}
		$receipt = $directory . '/provision-complete';
		if (!self::exists($receipt)) {
			return null;
		}
		self::privateDirectory($directory);
		self::privateFile($receipt);
		$record = json_decode(file_get_contents($receipt), true, flags: JSON_THROW_ON_ERROR);
		if (($record['fleet_pending'] ?? false) !== true) {
			return 'Installer provisioning complete.';
		}
		$fleet = dirname($directory) . '/fleet';
		$file = $fleet . '/seed.json';
		if (!self::exists($file)) {
			return 'Installer provisioning complete. Fleet seed absent.';
		}
		self::privateDirectory($fleet);
		self::privateFile($file);
		if (filesize($file) > 65536) {
			return 'Fleet seed invalid.';
		}
		try {
			$mode = FactorySeed::parse(file_get_contents($file), time())->mode;
		} catch (RuntimeException) {
			return 'Fleet seed invalid or expired.';
		}
		return 'Fleet seed pending: ' . $mode;
	}

	public function consume(): void {
		$pending = $this->directory . '/provision-pending';
		$applying = $this->directory . '/provision-applying';
		if (!self::exists($pending) && !self::exists($applying)) {
			return;
		}
		self::privateDirectory($this->directory);
		$lockPath = $this->directory . '/provision.lock';
		if (self::exists($lockPath)) {
			self::privateFile($lockPath);
		}
		$mask = umask(0077);
		try {
			$lock = fopen($lockPath, 'c+');
			if (!$lock || !flock($lock, LOCK_EX)) {
				throw new RuntimeException('Cannot lock first-boot provisioning.');
			}
			$this->apply($pending, $applying);
		} finally {
			if (isset($lock) && is_resource($lock)) {
				fclose($lock);
			}
			umask($mask);
		}
	}

	private function apply(string $pending, string $applying): void {
		$receipt = $this->directory . '/provision-complete';
		$first = self::exists($pending);
		if (!$first && !self::exists($applying)) {
			return;
		}
		if ($first && (self::exists($applying) || self::exists($receipt))) {
			throw new RuntimeException('A previous provisioning handoff already exists.');
		}
		$dir = $first ? $pending : $applying;
		self::privateDirectory($dir);
		$files = array_values(array_diff(scandir($dir), ['.', '..']));
		if (array_diff($files, ['lan','fleet_seed','admin_password_hash','settings'])) {
			throw new RuntimeException('Unexpected provisioning files.');
		}
		if (!$first && self::exists($receipt)) {
			self::privateFile($receipt);
			self::clean($applying, $files);
			return;
		}
		if (!$files) {
			throw new RuntimeException('The provisioning handoff is empty.');
		}
		$fleet = dirname($this->directory) . '/fleet';
		$destination = $fleet . '/seed.json';
		$hasSeed = in_array('fleet_seed', $files, true);
		if ($hasSeed) {
			if (self::exists($fleet)) {
				self::privateDirectory($fleet);
			}
			$source = $dir . '/fleet_seed';
			$alreadyLinked = !$first && self::exists($destination) && !is_link($destination)
				&& fileinode($source) === fileinode($destination) && stat($source)['dev'] === stat($destination)['dev'];
			self::privateFile($source, $alreadyLinked ? 2 : 1);
			if (self::exists($destination) && !$alreadyLinked) {
				throw new RuntimeException('A Fleet seed already exists.');
			}
			if (filesize($source) > 65536) {
				throw new RuntimeException('Fleet seed exceeds the handoff size limit.');
			}
			FactorySeed::parse(file_get_contents($source), time());
		}
		$expected = ConfigurationStore::INITIAL_XML;
		$hasSettings = in_array('settings', $files, true);
		if ($hasSettings) {
			// The guided installer's names, interfaces, LAN address and WebUI listener. Devices must exist on this machine.
			self::privateFile($dir . '/settings');
			$expected = \FreeSense\Installer\FirstBootSettings::fromJson((string)file_get_contents($dir . '/settings'))
				->apply($expected, fn(string $device): bool => LanAssignment::present($device, $this->collector) !== null);
		}
		$hasLan = in_array('lan', $files, true);
		if ($hasLan) {
			self::privateFile($dir . '/lan');
			if (filesize($dir . '/lan') > 15) {
				throw new RuntimeException('Invalid provisioning LAN device.');
			}
			$assignment = LanAssignment::present(file_get_contents($dir . '/lan'), $this->collector);
			if ($assignment === null) {
				throw new RuntimeException('Provisioning LAN device is absent.');
			}
			$expected = $assignment->apply($expected);
		}
		$hasHash = in_array('admin_password_hash', $files, true);
		if ($hasHash) {
			self::privateFile($dir . '/admin_password_hash');
			$hash = file_get_contents($dir . '/admin_password_hash');
			if ($this->accounts === null || !is_string($hash) || !\FreeSense\Auth\Accounts\AdministratorAccount::validHash($hash)) {
				throw new RuntimeException('Invalid administrator password handoff.');
			}
			$expected = \FreeSense\Auth\Accounts\AdministratorAccount::withHash($expected, $hash);
		}
		if ($first) {
			if ($this->store->read() !== ConfigurationStore::INITIAL_XML) {
				throw new RuntimeException('Provisioning requires the fresh configuration.');
			}
			if (!rename($pending, $applying)) {
				throw new RuntimeException('Cannot begin provisioning.');
			}
		}
		// A retry accepts only our exact result or the original fresh configuration.
		$this->store->update(static function (string $current) use ($expected): string {
			if ($current !== ConfigurationStore::INITIAL_XML && $current !== $expected) {
				throw new RuntimeException('Existing configuration conflicts with provisioning.');
			}
			return $expected;
		});
		if ($hasSeed && !self::exists($destination)) {
			if (!is_dir($fleet) && !mkdir($fleet, 0700)) {
				throw new RuntimeException('Cannot create private Fleet directory.');
			}
			if (!link($applying . '/fleet_seed', $destination)) {
				throw new RuntimeException('Cannot publish pending Fleet seed.');
			}
		}
		if ($hasHash) {
			// The configuration is committed; make the OS accounts match. A retry repeats this harmlessly.
			($this->accounts)();
		}
		// No secret, payload digest or device identity belongs in this local receipt.
		$summary = json_encode(['lan_applied' => $hasLan || $hasSettings, 'fleet_pending' => $hasSeed]
			+ ($hasSettings ? ['settings_applied' => true] : []) + ($hasHash ? ['admin_password_applied' => true] : []), JSON_THROW_ON_ERROR) . "\n";
		$tmp = $this->directory . '/.provision-receipt';
		if (self::exists($tmp)) {
			self::privateFile($tmp);
		}
		if (file_put_contents($tmp, $summary) !== strlen($summary) || !rename($tmp, $receipt)) {
			throw new RuntimeException('Cannot record completed provisioning.');
		}
		self::clean($applying, $files);
	}

	private static function exists(string $path): bool {
		return file_exists($path) || is_link($path);
	}

	private static function privateDirectory(string $dir): void {
		if (realpath($dir) !== $dir || !is_dir($dir) || fileowner($dir) !== 0 || filegroup($dir) !== 0 || (fileperms($dir) & 07777) !== 0700) {
			throw new RuntimeException('Provisioning requires a private root-owned directory.');
		}
	}

	private static function privateFile(string $path, int $links = 1): void {
		if (is_link($path) || !is_file($path) || fileowner($path) !== 0 || filegroup($path) !== 0
			|| (fileperms($path) & 07777) !== 0600 || stat($path)['nlink'] !== $links) {
			throw new RuntimeException('Unsafe provisioning handoff file.');
		}
	}

	private static function clean(string $dir, array $files): void {
		foreach ($files as $file) {
			if (!unlink($dir . '/' . $file)) {
				throw new RuntimeException('Cannot remove processed handoff file.');
			}
		}
		if (!rmdir($dir)) {
			throw new RuntimeException('Cannot finish handoff cleanup.');
		}
	}
}
