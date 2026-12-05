<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Config;

use Closure;
use FreeSense\System\CommandOutput;
use FreeSense\System\MountedDisks;
use FreeSense\System\Native\SystemFacts;
use FreeSense\System\Native\SystemInfo;
use InvalidArgumentException;
use RuntimeException;

/*
 * A USB memory key for moving settings between machines. Detection is by the USB attachment of a disk, so internal disks are never
 * offered. Only FAT (FAT12/16/32), UFS and ext2/3/4-style keys are used; anything else is reported with a reason. Keys are mounted
 * without execute, set-user-id or device access, and every command runs as an argument list without a shell.
 */
final class UsbKey {
	public const array SUPPORTED = ['msdosfs' => 'FAT32', 'ufs' => 'UFS', 'ext2fs' => 'ext2/3/4'];
	public const string FOLDER = 'FreeSense';
	public const int MINIMUM_BYTES = 8 * 1024 * 1024;
	private const string DISK = '/\A(?:da|ada|nda|mmcsd)[0-9]{1,3}\z/D';
	private const string PARTITION = '/\A(?:da|ada|nda|mmcsd)[0-9]{1,3}[sp][0-9]{1,3}[a-z]?\z/D';
	private const string FILE = '/\A[A-Za-z0-9][A-Za-z0-9._ -]{0,100}\.(?:fsc|xml)\z/D';

	/** @param ?Closure(list<string>): array{0: int, 1: string} $run runs a command, returns its exit code and output; tests supply canned answers */
	public function __construct(private readonly ?Closure $run = null, private readonly string $temporary = '/tmp', private readonly SystemFacts $facts = new SystemInfo()) {}

	/**
	 * USB disks that are not in use, each with what can be done with it.
	 *
	 * @return list<array{disk: string, device: string, bytes: int, model: string, filesystem: string, label: string, state: string, reason: string}>
	 */
	public function scan(): array {
		$busy = $this->busyDisks();
		$found = [];
		foreach (preg_split('/\s+/', trim((string)$this->facts->sysctlOrNull('kern.disks'))) ?: [] as $disk) {
			if (preg_match(self::DISK, $disk) !== 1 || isset($busy[$disk])) {
				continue;
			}
			$info = $this->output(['/usr/sbin/diskinfo', '-v', $disk]);
			if (preg_match('/#\s*Attachment/', $info) !== 1 || preg_match('/^\s*(umass-sim[0-9]*)\s*#\s*Attachment/m', $info) !== 1) {
				continue;
			}
			$bytes = preg_match('/^\s*([0-9]+)\s*#\s*mediasize in bytes/m', $info, $m) === 1 ? (int)$m[1] : 0;
			$model = preg_match('/^\s*(.+?)\s+#\s*Disk descr\./m', $info, $m) === 1 ? substr(preg_replace('/[^A-Za-z0-9 ._-]/', '', $m[1]) ?? '', 0, 40) : '';
			$found[] = $this->describe($disk, $bytes, trim($model));
		}
		usort($found, static fn(array $a, array $b): int => strnatcmp($a['disk'], $b['disk']));
		return $found;
	}

	/** @return array{disk: string, device: string, bytes: int, model: string, filesystem: string, label: string, state: string, reason: string} */
	private function describe(string $disk, int $bytes, string $model): array {
		$entry = ['disk' => $disk, 'device' => '/dev/' . $disk, 'bytes' => $bytes, 'model' => $model, 'filesystem' => 'unknown', 'label' => '', 'state' => 'unsupported', 'reason' => ''];
		if ($bytes < self::MINIMUM_BYTES) {
			$entry['reason'] = 'The key is too small or its size cannot be read.';
			return $entry;
		}
		foreach ($this->candidates($disk) as $device) {
			$type = strtolower(trim($this->output(['/usr/sbin/fstyp', $device])));
			$type = preg_match('/\A[a-z0-9]+/', $type, $m) === 1 ? $m[0] : '';
			if ($type === '') {
				continue;
			}
			if (isset(self::SUPPORTED[$type])) {
				return ['device' => $device, 'filesystem' => $type, 'state' => 'ready', 'reason' => ''] + $entry;
			}
			$entry['filesystem'] = $type;
		}
		$entry['reason'] = $entry['filesystem'] === 'unknown'
			? 'The key has no file system FreeSense can read. Format it as FAT32.'
			: 'The ' . $entry['filesystem'] . ' file system is not supported. Format the key as FAT32.';
		return $entry;
	}

	/** @return list<string> the partitions of a disk, or the whole disk when it has none */
	private function candidates(string $disk): array {
		$devices = [];
		foreach (explode("\n", $this->output(['/sbin/gpart', 'show', '-p', $disk])) as $line) {
			if (preg_match('/\s(' . preg_quote($disk, '/') . '[sp][0-9]{1,3}[a-z]?)\s/', $line, $m) === 1 && preg_match(self::PARTITION, $m[1]) === 1) {
				$devices[] = '/dev/' . $m[1];
			}
		}
		return $devices === [] ? ['/dev/' . $disk] : $devices;
	}

	/** @return array<string, true> disks with a mounted file system */
	private function busyDisks(): array {
		return MountedDisks::find(fn(array $argv): string => $this->output($argv));
	}

	/** Mounts a ready key and returns the directory. Always give it back with unmount(). */
	public function mount(string $device, string $filesystem, bool $write): string {
		if (preg_match('#\A/dev/(?:da|ada|nda|mmcsd)[0-9]{1,3}(?:[sp][0-9]{1,3}[a-z]?)?\z#D', $device) !== 1 || !isset(self::SUPPORTED[$filesystem])) {
			throw new InvalidArgumentException('That is not a usable USB key device.');
		}
		$directory = rtrim($this->temporary, '/') . '/fs-usb-' . bin2hex(random_bytes(6));
		if (!mkdir($directory, 0700)) {
			throw new RuntimeException('Cannot prepare a place to mount the USB key.');
		}
		$options = ($write ? 'rw,sync' : 'ro') . ',noexec,nosuid';
		[$code] = $this->execute(['/sbin/mount', '-t', $filesystem, '-o', $options, $device, $directory]);
		if ($code !== 0) {
			@rmdir($directory);
			throw new RuntimeException('The USB key could not be mounted. It may be damaged or write-protected.');
		}
		return $directory;
	}

	public function unmount(string $directory): void {
		if (preg_match('#/fs-usb-[0-9a-f]{12}\z#D', $directory) !== 1) {
			throw new InvalidArgumentException('Not a USB mount directory.');
		}
		[$code] = $this->execute(['/sbin/umount', $directory]);
		if ($code !== 0) {
			[$code] = $this->execute(['/sbin/umount', '-f', $directory]);
		}
		@rmdir($directory);
		if ($code !== 0) {
			throw new RuntimeException('The USB key could not be unmounted. Wait a moment before removing it.');
		}
	}

	/**
	 * Settings files on a mounted key, newest first: in the FreeSense folder and at the top level.
	 *
	 * @return list<array{path: string, name: string, size: int, modified: int}>
	 */
	public function files(string $directory): array {
		$files = [];
		foreach (['' => $directory, self::FOLDER . '/' => $directory . '/' . self::FOLDER] as $prefix => $folder) {
			$prefix = (string)$prefix;
			if (!is_dir($folder) || is_link($folder)) {
				continue;
			}
			foreach (scandir($folder) ?: [] as $name) {
				$path = $folder . '/' . $name;
				if (preg_match(self::FILE, $name) === 1 && is_file($path) && !is_link($path) && ($size = filesize($path)) !== false && $size > 0
					&& $size <= SettingsBundle::MAXIMUM_BYTES * 2) {
					$files[] = ['path' => $prefix . $name, 'name' => $name, 'size' => $size, 'modified' => (int)filemtime($path)];
				}
			}
		}
		usort($files, static fn(array $a, array $b): int => $b['modified'] <=> $a['modified'] ?: strcmp($a['path'], $b['path']));
		return $files;
	}

	public function read(string $directory, string $path): string {
		$file = $this->resolve($directory, $path);
		$content = is_file($file) && !is_link($file) ? file_get_contents($file, false, null, 0, SettingsBundle::MAXIMUM_BYTES * 2 + 1) : false;
		if ($content === false || $content === '' || strlen($content) > SettingsBundle::MAXIMUM_BYTES * 2) {
			throw new RuntimeException('The file cannot be read from the key.');
		}
		return $content;
	}

	/** Writes a file into the FreeSense folder through a temporary name, so an unplugged key never holds half a file. */
	public function write(string $directory, string $name, string $content): string {
		if (preg_match(self::FILE, $name) !== 1) {
			throw new InvalidArgumentException('Invalid settings file name.');
		}
		$folder = $directory . '/' . self::FOLDER;
		if (is_link($folder) || (!is_dir($folder) && !mkdir($folder, 0755))) {
			throw new RuntimeException('Cannot create the FreeSense folder on the key.');
		}
		$free = @disk_free_space($directory);
		if ($free !== false && $free < strlen($content) + 65536) {
			throw new RuntimeException('There is not enough free space on the key.');
		}
		$part = $folder . '/.' . $name . '.part';
		$handle = @fopen($part, 'wb');
		if ($handle === false) {
			throw new RuntimeException('The key cannot be written to. It may be write-protected.');
		}
		$ok = fwrite($handle, $content) === strlen($content) && fflush($handle) && (!function_exists('fsync') || fsync($handle));
		fclose($handle);
		if (!$ok || !rename($part, $folder . '/' . $name)) {
			@unlink($part);
			throw new RuntimeException('Writing to the key failed.');
		}
		return self::FOLDER . '/' . $name;
	}

	private function resolve(string $directory, string $path): string {
		if (preg_match('#\A(?:' . preg_quote(self::FOLDER, '#') . '/)?[A-Za-z0-9][A-Za-z0-9._ -]{0,100}\.(?:fsc|xml)\z#D', $path) !== 1) {
			throw new InvalidArgumentException('Invalid settings file name.');
		}
		if (str_contains($path, '/') && is_link($directory . '/' . self::FOLDER)) {
			throw new InvalidArgumentException('Invalid settings file name.');
		}
		return $directory . '/' . $path;
	}

	/** @param list<string> $argv */
	private function output(array $argv): string {
		return $this->execute($argv)[1];
	}

	/** @param list<string> $argv @return array{0: int, 1: string} */
	private function execute(array $argv): array {
		if ($this->run !== null) {
			return ($this->run)($argv);
		}
		$result = CommandOutput::read($argv, 1 << 16);
		return [$result->exitCode, $result->stdout];
	}
}
