<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Installer;

use InvalidArgumentException;

/*
 * Everything one installation needs, in one validated shape. The unattended file and the guided front end both produce
 * this: {"storage": {...}, "settings": {...}, "repository": "...", "packages": [...], "console": "both",
 * "admin_password": "..." | "admin_password_hash": "..."}. Storage takes disks, firmware (auto, uefi, bios or both), filesystem (ufs or zfs),
 * layout (ZFS stripe, mirror, raid10, raidz1 to raidz3; UFS stripe or mirror), swap (MiB), pool, esp (EFI partition MiB), force_4k,
 * encrypt (GELI, ZFS only) with its passphrase, encrypt_swap and mirror_swap. A restored installation gives "restore_configuration" (a saved
 * configuration, XML) instead of settings and the administrator password: the accounts, names and network come from it.
 */
final readonly class InstallConfiguration {
	public const int MAXIMUM_FILE_BYTES = 65536;
	public const int MINIMUM_PASSWORD_BYTES = 8;
	public const int MAXIMUM_PASSWORD_BYTES = 72;
	private const array KEYS = ['storage', 'settings', 'repository', 'fingerprint', 'packages', 'console', 'admin_password', 'admin_password_hash', 'restore_configuration', 'restore_original'];
	private const array STORAGE_KEYS = ['disks', 'firmware', 'filesystem', 'layout', 'swap', 'pool', 'encrypt', 'passphrase', 'encrypt_swap', 'mirror_swap', 'force_4k', 'esp'];

	/** @param list<string> $disks @param list<string> $packages */
	public function __construct(public array $disks, public string $firmware, public string $filesystem, public string $layout, public int $swap,
		public string $pool, public ?FirstBootSettings $settings, public string $repository, public array $packages, public string $console,
		public ?string $adminHash, public ?string $fingerprint = null, public ?string $restoreXml = null,
		public ?string $restoreOriginal = null, public bool $encrypt = false, #[\SensitiveParameter] public ?string $passphrase = null,
		public bool $encryptSwap = false, public bool $mirrorSwap = false, public bool $force4k = true,
		public int $esp = StorageRequest::DEFAULT_ESP_MEBIBYTES) {}

	/** The host name and domain of the machine, from the first-boot settings or the restored configuration. */
	public function fullName(): string {
		return $this->settings !== null ? $this->settings->hostname . '.' . $this->settings->domain : self::restoredName((string)$this->restoreXml);
	}

	/** Host name and domain written in a configuration, or the defaults when it holds none that is valid. */
	public static function restoredName(string $xml): string {
		$document = \FreeSense\Config\ConfigurationDocument::parse($xml);
		$host = $document->getElementsByTagName('hostname')->item(0)?->textContent ?? '';
		$domain = $document->getElementsByTagName('domain')->item(0)?->textContent ?? '';
		return (preg_match('/\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\z/D', $host) === 1 ? $host : 'FreeSense') . '.'
			. (preg_match('/\A(?=.{1,253}\z)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\z/D', $domain) === 1
			? $domain : 'home.arpa');
	}

	/** @param array<string, mixed> $input */
	public static function fromArray(array $input): self {
		$restore = $input['restore_configuration'] ?? null;
		if (array_diff(array_keys($input), self::KEYS) !== [] || !isset($input['storage'], $input['repository']) || ($restore === null) !== isset($input['settings'])) {
			throw new InvalidArgumentException('The install configuration needs storage, a repository and either settings or a saved configuration, and nothing else unknown.');
		}
		if ($restore !== null) {
			if (!is_string($restore) || isset($input['admin_password']) || isset($input['admin_password_hash'])) {
				throw new InvalidArgumentException('A saved configuration brings its own accounts: give no administrator password.');
			}
			\FreeSense\Config\ConfigurationDocument::parse($restore);
		}
		$original = $input['restore_original'] ?? null;
		if ($original !== null && ($restore === null || !is_string($original) || $original === '')) {
			throw new InvalidArgumentException('An original file belongs to a saved configuration.');
		}
		$storage = $input['storage'];
		if (!is_array($storage) || array_diff(array_keys($storage), self::STORAGE_KEYS) !== [] || !isset($storage['disks']) || !is_array($storage['disks'])
			|| !array_is_list($storage['disks'])) {
			throw new InvalidArgumentException('Storage needs a list of disks.');
		}
		foreach ($storage['disks'] as $disk) {
			if (!is_string($disk)) {
				throw new InvalidArgumentException('A disk name is text.');
			}
		}
		$firmware = $storage['firmware'] ?? 'auto';
		if ($firmware !== 'auto' && !in_array($firmware, StorageRequest::BOOT_SCHEMES, true)) {
			throw new InvalidArgumentException('Firmware is auto, uefi, bios or both.');
		}
		$flags = [];
		foreach (['encrypt' => false, 'encrypt_swap' => false, 'mirror_swap' => false, 'force_4k' => true] as $key => $default) {
			$flags[$key] = $storage[$key] ?? $default;
			if (!is_bool($flags[$key])) {
				throw new InvalidArgumentException("Storage option $key is true or false.");
			}
		}
		$passphrase = $storage['passphrase'] ?? null;
		if ($passphrase !== null && !is_string($passphrase)) {
			throw new InvalidArgumentException('The disk passphrase is text.');
		}
		$esp = $storage['esp'] ?? StorageRequest::DEFAULT_ESP_MEBIBYTES;
		if (!is_int($esp)) {
			throw new InvalidArgumentException('The EFI partition size is a whole number of mebibytes.');
		}
		$swap = $storage['swap'] ?? 0;
		if (!is_int($swap)) {
			throw new InvalidArgumentException('Swap is a whole number of mebibytes.');
		}
		$settings = $input['settings'] ?? [];
		if (!is_array($settings)) {
			throw new InvalidArgumentException('Settings are an object.');
		}
		$packages = $input['packages'] ?? PackageInstaller::DEFAULT_PACKAGES;
		if (!is_array($packages) || !array_is_list($packages)) {
			throw new InvalidArgumentException('Packages are a list.');
		}
		$console = $input['console'] ?? 'both';
		if (!is_string($console) || !in_array($console, TargetConfiguration::CONSOLES, true)) {
			throw new InvalidArgumentException('Console is video, serial or both.');
		}
		$hash = null;
		if ($restore !== null) {
			// Nothing to hash: the accounts are in the saved configuration.
		} elseif (isset($input['admin_password'], $input['admin_password_hash']) || (!isset($input['admin_password']) && !isset($input['admin_password_hash']))) {
			throw new InvalidArgumentException('Give the administrator password or its hash, not both.');
		}
		if ($restore !== null) {
		} elseif (isset($input['admin_password'])) {
			$password = $input['admin_password'];
			if (!is_string($password) || strlen($password) < self::MINIMUM_PASSWORD_BYTES || strlen($password) > self::MAXIMUM_PASSWORD_BYTES) {
				throw new InvalidArgumentException('The administrator password must be 8 to 72 bytes.');
			}
			$hash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
		} else {
			$hash = $input['admin_password_hash'];
		}
		if ($restore === null && !is_string($hash)) {
			throw new InvalidArgumentException('The administrator password hash is text.');
		}
		if (!is_string($input['repository'])) {
			throw new InvalidArgumentException('The repository is a URL.');
		}
		// Constructing the helpers validates their parts now, before any disk is touched.
		$fingerprint = $input['fingerprint'] ?? null;
		if ($fingerprint !== null && !is_string($fingerprint)) {
			throw new InvalidArgumentException('The key fingerprint is text.');
		}
		new PackageInstaller('/mnt', $input['repository'], $packages, fingerprint: $fingerprint);
		$filesystem = (string)($storage['filesystem'] ?? 'ufs');
		$layout = (string)($storage['layout'] ?? 'stripe');
		// The storage rules (disk counts, encryption, swap) are checked here with placeholder sizes, before any disk is probed.
		$placeholders = array_fill_keys($storage['disks'], StorageRequest::MINIMUM_DISK_BYTES);
		if ($placeholders === [] || count($placeholders) !== count($storage['disks'])) {
			throw new InvalidArgumentException('Choose distinct disks for installation.');
		}
		new StorageRequest($placeholders, $firmware === 'auto' ? 'uefi' : $firmware, $filesystem, $layout, $swap, (string)($storage['pool'] ?? 'zroot'),
				$flags['encrypt'], $passphrase, $flags['encrypt_swap'], $flags['mirror_swap'], $flags['force_4k'], $esp);
		return new self($storage['disks'], $firmware, $filesystem, $layout, $swap,
			(string)($storage['pool'] ?? 'zroot'), $restore === null ? FirstBootSettings::fromArray($settings) : null, $input['repository'],
				$packages, $console, $hash, $fingerprint, $restore, $original, $flags['encrypt'], $passphrase, $flags['encrypt_swap'], $flags['mirror_swap'],
				$flags['force_4k'], $esp);
	}

	public static function fromJson(string $json): self {
		if (strlen($json) > self::MAXIMUM_FILE_BYTES) {
			throw new InvalidArgumentException('The install configuration is too large.');
		}
		$data = json_decode($json, true, 16, JSON_THROW_ON_ERROR);
		if (!is_array($data)) {
			throw new InvalidArgumentException('The install configuration is an object.');
		}
		return self::fromArray($data);
	}

	/** @param array<string, int> $diskBytes sizes of the chosen disks @param string $detectedFirmware uefi or bios as the machine booted */
	public function storageRequest(array $diskBytes, string $detectedFirmware): StorageRequest {
		$sizes = [];
		foreach ($this->disks as $disk) {
			if (!isset($diskBytes[$disk])) {
				throw new InvalidArgumentException("Disk $disk was not found.");
			}
			$sizes[$disk] = $diskBytes[$disk];
		}
		return new StorageRequest($sizes, $this->firmware === 'auto' ? $detectedFirmware : $this->firmware, $this->filesystem, $this->layout, $this->swap, $this->pool,
			$this->encrypt, $this->passphrase, $this->encryptSwap, $this->mirrorSwap, $this->force4k, $this->esp);
	}
}
