<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use FreeSense\Config\PrivateFile;
use FreeSense\System\CommandOutput;
use RuntimeException;

/** Bootstrap once from the FreeBSD base trust anchors. Unbound maintains its RFC 5011 state thereafter. */
final class DnssecTrust {
	public static function file(): string {
		$directory = getenv('FREESENSE_DNSSEC_DIR') ?: '/var/db/freesense-dnssec';
		if (strlen($directory) > 512 || !preg_match('~\A/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*/)*[A-Za-z0-9_-][A-Za-z0-9._-]*\z~', $directory)) {
			throw new RuntimeException('Invalid DNSSEC trust directory.');
		}
		return $directory . '/anchors/root.key';
	}

	/** local-unbound-anchor -l lists compiled public DS records, then its HTTPS bootstrap certificate. */
	public static function records(string $output): string {
		$header = explode("\n\n", str_replace("\r\n", "\n", trim($output)), 2)[0];
		$records = [];
		foreach (explode("\n", $header) as $line) {
			if (!preg_match('/\A\. IN DS ([0-9]{1,5}) ([0-9]{1,3}) (2|4) ([A-Fa-f0-9]+)\z/', $line, $m)
				|| (int)$m[1] > 65535 || !(int)$m[2] || (int)$m[2] > 255 || strlen($m[4]) !== ($m[3] === '2' ? 64 : 96)
				|| isset($records[$line]) || count($records) >= 8) {
				throw new RuntimeException('Unrecognized root trust anchors in FreeBSD base.');
			}
			$records[$line] = true;
		}
		return implode("\n", array_keys($records)) . "\n";
	}

	/** The caller owns the resolver service lock. The persistent parent is controlled by root. */
	public static function prepare(): void {
		$file = self::file();
		$keys = dirname($file);
		$base = dirname($keys);
		if (!is_dir($base)) {
			if (!@mkdir($base, 0755) || !chmod($base, 0755)) throw new RuntimeException('Cannot create DNSSEC trust directory.');
		}
		clearstatcache(true);
		$parent = lstat($base);
		if (realpath($base) !== $base || $parent === false || $parent['uid'] !== 0 || ($parent['mode'] & 0177777) !== 0040755) {
			throw new RuntimeException('DNSSEC trust requires a root-owned directory.');
		}
		$uid = CommandOutput::read(['/usr/bin/id', '-u', 'unbound'], 16);
		if ($uid->exitCode !== 0 || !preg_match('/\A[1-9][0-9]{0,8}\s*\z/', $uid->stdout)) {
			throw new RuntimeException('The Unbound service account is unavailable.');
		}
		$owner = (int)$uid->stdout;
		$marker = PrivateFile::read($base . '/initialized', 16);
		if ($marker !== null && $marker !== "RFC5011\n") throw new RuntimeException('Invalid DNSSEC trust initialization record.');
		if (!is_dir($keys) && !is_link($keys) && $marker === null) self::bootstrap($base, $keys);
		clearstatcache(true);
		$directory = @lstat($keys);
		$record = @lstat($file);
		if ($directory === false || ($directory['mode'] & 0177777) !== 0040700 || $directory['uid'] !== $owner
			|| $record === false || !in_array($record['mode'] & 0177777, [0100600,0100640,0100644], true) || $record['uid'] !== $owner
			|| $record['nlink'] !== 1 || $record['size'] < 20 || $record['size'] > 262144) {
			throw new RuntimeException('The managed DNSSEC trust state is missing or unsafe.');
		}
		// An empty or comments-only file can pass a textual configuration check without a usable root anchor.
		$data = file_get_contents($file, length:262145);
		if (!is_string($data) || strlen($data) > 262144 || !preg_match('/^\.[ \t]+(?:[0-9]+[ \t]+)?IN[ \t]+(?:DS|DNSKEY)[ \t]+[0-9]+[ \t]+/mi', $data)) {
			throw new RuntimeException('The DNSSEC trust file has no root anchor. Inspect the preserved trust state.');
		}
		if ($marker === null) PrivateFile::replace($base . '/initialized', "RFC5011\n");
	}

	private static function bootstrap(string $base, string $keys): void {
		$anchors = CommandOutput::read(['/usr/sbin/local-unbound-anchor', '-l'], 32768);
		if ($anchors->exitCode !== 0) throw new RuntimeException('Could not obtain the root trust anchors from FreeBSD base.');
		$records = self::records($anchors->stdout);
		$temp = $base . '/.seed-' . bin2hex(random_bytes(8));
		if (!mkdir($temp, 0700)) throw new RuntimeException('Could not stage DNSSEC trust state.');
		try {
			$file = $temp . '/root.key';
			PrivateFile::replace($file, $records);
			if (!chgrp($file, 'unbound') || !chown($file, 'unbound') || !chgrp($temp, 'unbound') || !chown($temp, 'unbound')
				|| !rename($temp, $keys)) throw new RuntimeException('Could not install the initial DNSSEC trust anchors.');
		} finally {
			if (is_dir($temp)) {
				if (is_file($temp . '/root.key')) unlink($temp . '/root.key');
				rmdir($temp);
			}
		}
	}
}

