<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Backup;

use FreeSense\Config\PrivateFile;
use InvalidArgumentException;
use RuntimeException;
use SQLite3;

/**
 * Files outside the configuration that a backup can carry: the SSH host keys, DHCP lease databases and the captive
 * portal database. Only these fixed names are ever read or written; a backup naming anything else is refused.
 */
final readonly class BackupExtraData {
	public const int MAX_FILE_BYTES = 16 * 1024 * 1024;
	/** name => [group, installed path, mode] */
	private const array FILES = [
		'ssh_host_ed25519_key' => ['ssh', '/etc/ssh/ssh_host_ed25519_key', 0600],
		'ssh_host_ed25519_key.pub' => ['ssh', '/etc/ssh/ssh_host_ed25519_key.pub', 0644],
		'ssh_host_ecdsa_key' => ['ssh', '/etc/ssh/ssh_host_ecdsa_key', 0600],
		'ssh_host_ecdsa_key.pub' => ['ssh', '/etc/ssh/ssh_host_ecdsa_key.pub', 0644],
		'ssh_host_rsa_key' => ['ssh', '/etc/ssh/ssh_host_rsa_key', 0600],
		'ssh_host_rsa_key.pub' => ['ssh', '/etc/ssh/ssh_host_rsa_key.pub', 0644],
		'dhcp-leases.csv' => ['dhcp', '/var/db/freesense-dhcp4/leases.csv', 0600],
		'dhcpv6-leases.csv' => ['dhcp6', '/var/db/freesense-kea6/leases6.csv', 0600],
		'portal.sqlite' => ['portal', '/var/db/freesense-portal/portal.sqlite', 0600],
	];

	/** @param string $root prefixed to every path; empty on the appliance */
	public function __construct(private string $root = '') {}

	/**
	 * @param list<string> $groups of ssh, dhcp, dhcp6 and portal
	 * @return array<string,string> name => contents of the files that exist
	 */
	public function collect(array $groups): array {
		$files = [];
		foreach (self::FILES as $name => [$group, $path]) {
			$full = $this->root . $path;
			if (!in_array($group, $groups, true) || !is_file($full) || is_link($full) || filesize($full) === 0) {
				continue;
			}
			if (filesize($full) > self::MAX_FILE_BYTES) {
				throw new RuntimeException("$name is too large for a backup.");
			}
			$contents = str_ends_with($name, '.sqlite') ? self::snapshot($full) : file_get_contents($full);
			if ($contents === false) {
				throw new RuntimeException("Cannot read $name.");
			}
			$files[$name] = $contents;
		}
		return $files;
	}

	/** @throws InvalidArgumentException for a name that is not one of the fixed files */
	public static function group(string $name): string {
		return self::FILES[$name][0] ?? throw new InvalidArgumentException('The backup carries an unknown data file.');
	}

	/** @param array<string,string> $files @return list<string> warnings */
	public function restore(array $files): array {
		$warnings = [];
		foreach ($files as $name => $contents) {
			self::group($name);
			[, $path, $mode] = self::FILES[$name];
			$full = $this->root . $path;
			try {
				if (!is_dir(dirname($full)) && !mkdir(dirname($full), 0700, true) && !is_dir(dirname($full))) {
					throw new RuntimeException('Cannot create the directory.');
				}
				if (str_ends_with($name, '.sqlite') && is_file($full . '-journal')) {
					unlink($full . '-journal');
				}
				PrivateFile::replace($full, $contents);
				chmod($full, $mode);
			} catch (RuntimeException) {
				$warnings[] = "$name could not be restored.";
			}
		}
		return $warnings;
	}

	/** A consistent copy of a database that may be in use. */
	private static function snapshot(string $path): string|false {
		$copy = tempnam(sys_get_temp_dir(), 'fs-backup-db-');
		if ($copy === false) {
			return false;
		}
		try {
			$source = new SQLite3($path, SQLITE3_OPEN_READONLY);
			$source->busyTimeout(5000);
			$target = new SQLite3($copy);
			$source->backup($target);
			$source->close();
			$target->close();
			return file_get_contents($copy);
		} finally {
			unlink($copy);
		}
	}
}
