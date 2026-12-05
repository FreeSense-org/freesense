<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Installer;

use FreeSense\Config\Import\ImportedConfiguration;
use InvalidArgumentException;
use RuntimeException;

/*
 * The files that turn the installed packages into a FreeSense appliance: mounts, loader and boot settings, services and
 * the private first-boot handoff (settings and administrator password hash). Content is pure; write() touches the disk.
 */
final readonly class TargetConfiguration {
	public const string CONFIG_DIRECTORY = '/cf/conf/freesense';
	public const array PANIC_LOADER = ['debug.debugger_on_panic' => '0'];
	public const array CONSOLES = ['video', 'serial', 'both'];
	/** The rc.conf of every appliance apart from its name and what its disks need; the cloud images use it too. */
	public const array APPLIANCE_RC = ['sshd_enable' => 'NO', 'nuageinit_enable' => 'NO',
		'firstboot_pkg_upgrade_enable' => 'NO', 'network_interfaces' => 'lo0', 'ifconfig_DEFAULT' => 'NOAUTO', 'ipv6_network_interfaces' => 'none',
		'ntpd_enable' => 'NO', 'ntpdate_enable' => 'NO', 'local_unbound_enable' => 'NO', 'inetd_enable' => 'NO', 'sendmail_enable' => 'NONE',
		'syslogd_flags' => '-ss', 'freesense_config_enable' => 'YES', 'rc_startmsgs' => 'YES', 'defaultroute_delay' => '0',
		'freesense_routing_enable' => 'YES', 'gateway_enable' => 'NO', 'pf_enable' => 'NO',
		// The scponly package's rc script has no default of its own, and rc warns at every boot without one.
		'scponlyc_enable' => 'NO'];

	public const string DEFAULT_VERSION = '2.0.0-DEVELOPMENT';

	/** Either settings and an administrator hash (a new installation) or a saved configuration to restore, never both. */
	public function __construct(private StoragePlan $plan, private ?FirstBootSettings $settings, private ?string $adminHash,
		private string $firmware = 'uefi', private string $console = 'both', private string $version = self::DEFAULT_VERSION, private ?string $restoreXml = null,
		private ?string $restoreOriginal = null) {
		if ($restoreXml !== null ? ($settings !== null || $adminHash !== null) : ($settings === null || $adminHash === null
			|| preg_match('/\A\$2[aby]\$(?:0[4-9]|[12][0-9]|3[01])\$[A-Za-z0-9.\/]{53}\z/D', $adminHash) !== 1)) {
			throw new InvalidArgumentException('Give settings with a bcrypt administrator hash, or a saved configuration alone.');
		}
		if (!in_array($console, self::CONSOLES, true) || !in_array($firmware, StorageRequest::BOOT_SCHEMES, true)) {
			throw new InvalidArgumentException('Unknown console or firmware.');
		}
		if (preg_match('/\A[0-9A-Za-z._-]{1,40}\z/D', $version) !== 1) {
			throw new InvalidArgumentException('Invalid version text.');
		}
	}

	/** @return array<string, array{0: int, 1: string}> target path => [mode, content] for the ordinary files */
	public function files(string $hostId): array {
		if (preg_match('/\A[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\z/D', $hostId) !== 1) {
			throw new InvalidArgumentException('Invalid host identifier.');
		}
		$pending = self::CONFIG_DIRECTORY . '/provision-pending';
		$handoff = $this->restoreXml !== null ? [self::CONFIG_DIRECTORY . '/config.xml' => [0600, $this->restoreXml], self::CONFIG_DIRECTORY . '/restore-pending' => [0600, 'accounts']]
				+ ($this->restoreOriginal === null ? [] : [self::CONFIG_DIRECTORY . '/' . ImportedConfiguration::ORIGINAL => [0600, $this->restoreOriginal],
					self::CONFIG_DIRECTORY . '/' . ImportedConfiguration::REBUILD => [0600, "imported
"]])
			: [$pending . '/settings' => [0600, $this->settings->toJson()], $pending . '/admin_password_hash' => [0600, $this->adminHash]];
		return [
			'/etc/fstab' => [0644, "# Device\tMountpoint\tFStype\tOptions\tDump\tPass#\n" . $this->plan->fstab],
			'/boot/loader.conf' => [0644, self::assignments($this->loader())],
			'/etc/rc.conf' => [0644, self::assignments($this->rc())],
			'/etc/version' => [0644, $this->version . "\n"],
			'/etc/hostid' => [0644, $hostId . "\n"],
		] + $handoff;
	}

	/** @return array<string, string> */
	public function loader(): array {
		// Disks that boot either way name no console: the loader refuses a list holding a name its firmware does not have.
		$video = match ($this->firmware) {
			'uefi' => 'efi',
			'bios' => 'vidconsole',
			default => null,
		};
		$console = match ($this->console) {
			'serial' => 'comconsole',
			'video' => $video,
			default => $video === null ? null : "$video,comconsole",
		};
		$entries = ['autoboot_delay' => '3', 'beastie_disable' => 'NO', 'loader_logo' => 'none'] + ($console === null ? [] : ['console' => $console])
			+ ['boot_mute' => 'YES', 'init_rc' => '/usr/local/FreeSense/boot/rc',
			// The video console has 16 colours: the dark-yellow slot (ANSI colour 3) becomes the FreeSense orange used by the installer and the console menu.
			'kern.vt.color.3.rgb' => '255,138,0'];
		if ($this->console !== 'video') {
			$entries += ['comconsole_speed' => '115200', 'boot_multicons' => 'YES', 'boot_serial' => 'YES'];
		}
		return $entries + self::PANIC_LOADER + $this->plan->loader;
	}

	/** @return array<string, string> */
	public function rc(): array {
		return ['hostname' => $this->restoreXml !== null ? InstallConfiguration::restoredName($this->restoreXml) : $this->settings->hostname . '.'
			. $this->settings->domain] + self::APPLIANCE_RC + $this->plan->rc;
	}

	/**
	 * The physical consoles run the FreeSense console; every other terminal stays off. The serial console opens the callout
	 * device (`cuau0`, see ConsoleSession), so login sees that name, and pam_securetty accepts uid 0 (root and the
	 * administrator) there only when /etc/ttys lists it as secure.
	 */
	public static function ttys(string $current): string {
		$out = [];
		$callout = false;
		foreach (explode("\n", rtrim($current, "\n")) as $line) {
			$fields = preg_split('/\s+/', trim($line));
			$tty = $fields[0] ?? '';
			if ($tty === 'cuau0') {
				$callout = true;
				$line = "cuau0\tnone\tunknown\toff secure";
			} elseif ($tty === 'ttyv0' || $tty === 'ttyu0') {
				// A machine without that serial port would respawn the console every few seconds (init: "repeating too quickly").
				$line = "$tty\t\"/usr/local/sbin/freesense-console\"\tvt100\t" . ($tty === 'ttyu0' ? 'onifexists' : 'on') . ' secure';
			} elseif ($tty === 'console') {
				$line = "console\tnone\tunknown\toff secure";
			} elseif (preg_match('/\Atty[uv][0-9a-f]+\z/D', $tty) === 1) {
				$line = "$tty\tnone\tunknown\toff";
			}
			$out[] = $line;
		}
		if (!$callout) {
			$out[] = "cuau0\tnone\tunknown\toff secure";
		}
		return implode("\n", $out) . "\n";
	}

	/** @param array<string, string> $values */
	public static function assignments(array $values): string {
		$text = '';
		foreach ($values as $key => $value) {
			if (preg_match('/\A[A-Za-z0-9_.]+\z/D', $key) !== 1 || preg_match('/\A[A-Za-z0-9_.\/,:-]*\z/D', $value) !== 1) {
				throw new InvalidArgumentException('Unsafe value in a boot or service setting.');
			}
			$text .= "$key=\"$value\"\n";
		}
		return $text;
	}

	/** Create the files with their final modes. Directories under the configuration tree are private. */
	public function write(string $root, string $hostId): void {
		$private = $this->restoreXml !== null ? [self::CONFIG_DIRECTORY] : [self::CONFIG_DIRECTORY, self::CONFIG_DIRECTORY . '/provision-pending'];
		foreach ($this->files($hostId) as $path => [$mode, $content]) {
			$target = $root . $path;
			$directory = dirname($target);
			if (!is_dir($directory) && !mkdir($directory, 0755, true) && !is_dir($directory)) {
				throw new RuntimeException("Cannot create $directory.");
			}
			if (file_put_contents($target, $content) !== strlen($content) || !chmod($target, $mode)) {
				throw new RuntimeException("Cannot write $path.");
			}
		}
		foreach ($private as $directory) {
			if (!chmod($root . $directory, 0700)) {
				throw new RuntimeException("Cannot protect $directory.");
			}
		}
		$ttys = $root . '/etc/ttys';
		if (is_file($ttys)) {
			$new = self::ttys((string)file_get_contents($ttys));
			if (file_put_contents($ttys, $new) !== strlen($new)) {
				throw new RuntimeException('Cannot write the terminal table.');
			}
		}
	}

	/** @return list<InstallStep> steps for what a file write cannot do */
	public function steps(string $root): array {
		return [
			new InstallStep('Lock the root account', ['pw', '-R', $root, 'lock', 'root']),
			new InstallStep('Seed the boot entropy', ['dd', 'if=/dev/random', "of=$root/boot/entropy", 'bs=4096', 'count=1']),
			new InstallStep('Protect the boot entropy', ['chmod', '600', "$root/boot/entropy"]),
		];
	}
}
