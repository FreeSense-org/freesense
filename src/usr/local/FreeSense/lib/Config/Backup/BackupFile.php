<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Backup;

use Closure;
use FreeSense\Config\SettingsBundle;
use InvalidArgumentException;

/**
 * Turn an uploaded or downloaded backup into its XML: a 2.0 encrypted settings file, a 1.2 encrypted download
 * (`---- BEGIN config.xml ----`, OpenSSL AES-256-CBC) or plain XML. The passphrase goes to openssl on a private pipe.
 */
final class BackupFile {
	public const int MAX_BYTES = 33554432;
	private const string OLD_BEGIN = '---- BEGIN config.xml ----';
	private const string OLD_END = '---- END config.xml ----';

	/** Whether the bytes need a password: a 2.0 settings file or a 1.2 encrypted download. */
	public static function isEncrypted(string $bytes): bool {
		return SettingsBundle::isBundle($bytes) || str_starts_with(ltrim($bytes), self::OLD_BEGIN);
	}

	/** @param ?Closure(list<string>,string,string): ?string $openssl arguments, passphrase, input; null on failure */
	public static function open(string $bytes, string $passphrase, ?Closure $openssl = null): string {
		if (strlen($bytes) > self::MAX_BYTES) {
			throw new InvalidArgumentException('The backup file is too large.');
		}
		if (SettingsBundle::isBundle($bytes)) {
			self::needs($passphrase);
			return SettingsBundle::open($bytes, $passphrase);
		}
		if (str_starts_with(ltrim($bytes), self::OLD_BEGIN)) {
			self::needs($passphrase);
			return self::old($bytes, $passphrase, $openssl ?? self::openssl(...));
		}
		if ($passphrase !== '') {
			throw new InvalidArgumentException('The file is not encrypted. Leave the password empty.');
		}
		return $bytes;
	}

	private static function needs(string $passphrase): void {
		if ($passphrase === '') {
			throw new InvalidArgumentException('The configuration file is encrypted. Enter its password.');
		}
	}

	/** The pinned format: base64 between the tags; current, earlier and legacy key derivations are tried in turn. */
	private static function old(string $bytes, string $passphrase, Closure $openssl): string {
		$body = substr(ltrim($bytes), strlen(self::OLD_BEGIN));
		$end = strpos($body, self::OLD_END);
		$cipher = $end === false ? false : base64_decode((string)preg_replace('/\s+/', '', substr($body, 0, $end)), true);
		if ($cipher === false || $cipher === '') {
			throw new InvalidArgumentException('The encrypted configuration file is damaged.');
		}
		foreach ([['-md', 'sha256', '-pbkdf2', '-iter', '500000'], ['-md', 'sha256', '-pbkdf2', '-iter', '10000'], ['-md', 'md5']] as $derivation) {
			$plain = $openssl(['enc', '-d', '-aes-256-cbc', '-salt', ...$derivation], $passphrase, $cipher);
			if ($plain !== null && str_starts_with(ltrim($plain), '<')) {
				return $plain;
			}
		}
		throw new InvalidArgumentException('File decryption failed. Incorrect password or file is invalid.');
	}

	private static function openssl(array $arguments, string $passphrase, string $input): ?string {
		$file = tmpfile();
		if ($file === false || fwrite($file, $input) !== strlen($input) || !rewind($file)) {
			return null;
		}
		$process = @proc_open(['/usr/bin/openssl', ...$arguments, '-pass', 'fd:3'],
			[0 => $file, 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w'], 3 => ['pipe', 'r']], $pipes, null, ['PATH' => '/usr/bin:/bin']);
		if (!is_resource($process)) {
			fclose($file);
			return null;
		}
		fwrite($pipes[3], $passphrase . "\n");
		fclose($pipes[3]);
		$output = stream_get_contents($pipes[1], self::MAX_BYTES);
		fclose($pipes[1]);
		fclose($file);
		return proc_close($process) === 0 && is_string($output) && $output !== '' ? $output : null;
	}
}
