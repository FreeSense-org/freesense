<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Config;

use InvalidArgumentException;
use RuntimeException;

/*
 * The transfer file for a configuration: a short readable header (host, date, format) followed by the configuration encrypted with a
 * passphrase. A configuration holds password hashes and keys, so it never goes onto a USB key in the clear.
 *
 * The appliance PHP carries no openssl extension, so the cipher is the base system's own openssl program, always run as an argument
 * list and given its secret on a private pipe, never on the command line. Keys come from PBKDF2-SHA256 over the passphrase and a
 * per-file salt (64 bytes: one half encrypts with AES-256-CBC, the other authenticates). The HMAC-SHA256 covers the header and the
 * ciphertext and is checked before anything is decrypted, so a wrong passphrase or a changed file fails without producing output.
 *
 *   FSCONF1\n{"v":2,"host":"fw","created":"...","format":"2.0","kdf":"pbkdf2-sha256","iterations":600000,"salt":"..","tag":".."}\n<base64>\n
 */
final class SettingsBundle {
	public const string MAGIC = "FSCONF1\n";
	public const int MAXIMUM_BYTES = 32 * 1024 * 1024;
	public const int MINIMUM_PASSPHRASE = 8;
	private const int ITERATIONS = 600000;
	private const int MINIMUM_ITERATIONS = 100000;
	private const int MAXIMUM_ITERATIONS = 3000000;
	private const string OPENSSL = '/usr/bin/openssl';

	/** @param ?int $iterations only tests lower this */
	public static function seal(string $xml, string $passphrase, string $host, string $created, string $format, ?int $iterations = null): string {
		if (strlen($passphrase) < self::MINIMUM_PASSPHRASE) {
			throw new InvalidArgumentException('The passphrase needs at least 8 characters.');
		}
		if (strlen($xml) > self::MAXIMUM_BYTES) {
			throw new InvalidArgumentException('The configuration is too large to export.');
		}
		$iterations ??= self::ITERATIONS;
		$salt = random_bytes(16);
		$header = [
			'v' => 2, 'host' => preg_replace('/[^A-Za-z0-9.-]/', '', $host) ?? '', 'created' => $created, 'format' => $format,
			'kdf' => 'pbkdf2-sha256', 'iterations' => $iterations, 'salt' => base64_encode($salt),
		];
		[$encrypt, $authenticate] = self::keys($passphrase, $salt, $iterations);
		$cipher = self::crypt(true, $xml, $encrypt);
		$header['tag'] = base64_encode(hash_hmac('sha256', self::associated($header) . "\n" . $cipher, $authenticate, true));
		return self::MAGIC . json_encode($header, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES) . "\n" . chunk_split(base64_encode($cipher), 76, "\n");
	}

	/** The readable part, without the passphrase. @return array{host: string, created: string, format: string} */
	public static function describe(string $bundle): array {
		$header = self::header($bundle);
		return ['host' => (string)($header['host'] ?? ''), 'created' => (string)($header['created'] ?? ''), 'format' => (string)($header['format'] ?? '')];
	}

	public static function isBundle(string $bytes): bool {
		return str_starts_with($bytes, self::MAGIC);
	}

	public static function open(string $bundle, string $passphrase): string {
		$header = self::header($bundle);
		$iterations = $header['iterations'] ?? null;
		if (!is_int($iterations) || $iterations < self::MINIMUM_ITERATIONS || $iterations > self::MAXIMUM_ITERATIONS || ($header['kdf'] ?? '') !== 'pbkdf2-sha256') {
			throw new InvalidArgumentException('The settings file uses an unsupported key setting.');
		}
		$salt = base64_decode((string)($header['salt'] ?? ''), true);
		$tag = base64_decode((string)($header['tag'] ?? ''), true);
		$body = base64_decode(preg_replace('/\s+/', '', substr($bundle, (int)strpos($bundle, "\n", strlen(self::MAGIC)) + 1)) ?? '', true);
		if ($salt === false || strlen($salt) !== 16 || $tag === false || strlen($tag) !== 32 || $body === false || $body === '' || strlen($body) % 16 !== 0) {
			throw new InvalidArgumentException('The settings file is damaged.');
		}
		$withoutTag = $header;
		unset($withoutTag['tag']);
		[$encrypt, $authenticate] = self::keys($passphrase, $salt, $iterations);
		if (!hash_equals(hash_hmac('sha256', self::associated($withoutTag) . "\n" . $body, $authenticate, true), $tag)) {
			throw new InvalidArgumentException('Wrong passphrase, or the settings file is damaged.');
		}
		return self::crypt(false, $body, $encrypt);
	}

	/** @return array<string, mixed> */
	private static function header(string $bundle): array {
		if (strlen($bundle) > self::MAXIMUM_BYTES * 2 || !self::isBundle($bundle)) {
			throw new InvalidArgumentException('This is not a FreeSense settings file.');
		}
		$end = strpos($bundle, "\n", strlen(self::MAGIC));
		if ($end === false) {
			throw new InvalidArgumentException('The settings file is damaged.');
		}
		$header = json_decode(substr($bundle, strlen(self::MAGIC), $end - strlen(self::MAGIC)), true, 4);
		if (!is_array($header) || ($header['v'] ?? null) !== 2) {
			throw new InvalidArgumentException('The settings file has an unknown version.');
		}
		return $header;
	}

	/** The header is authenticated together with the data, so it cannot be swapped for another file's. */
	private static function associated(array $header): string {
		return json_encode($header, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
	}

	/** @return array{0: string, 1: string} the secret handed to openssl (hex text) and the HMAC key (raw) */
	private static function keys(string $passphrase, string $salt, int $iterations): array {
		$material = hash_pbkdf2('sha256', $passphrase, $salt, $iterations, 64, true);
		return [bin2hex(substr($material, 0, 32)), substr($material, 32)];
	}

	/**
	 * AES-256-CBC through the openssl program. The secret travels on its own pipe (descriptor 3); the data goes through standard
	 * input and output, moved in turns so neither pipe can fill up and stop the other.
	 */
	private static function crypt(bool $encrypt, string $data, string $secret): string {
		$process = @proc_open([self::OPENSSL, 'enc', $encrypt ? '-e' : '-d', '-aes-256-cbc', '-nosalt', '-pbkdf2', '-iter', '1', '-md', 'sha256', '-pass', 'fd:3'],
			[0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w'], 3 => ['pipe', 'r']], $pipes, null, ['PATH' => '/usr/bin:/bin']);
		if (!is_resource($process)) {
			throw new RuntimeException('The encryption program cannot be started.');
		}
		fwrite($pipes[3], $secret . "\n");
		fclose($pipes[3]);
		stream_set_blocking($pipes[0], false);
		stream_set_blocking($pipes[1], false);
		$output = '';
		$offset = 0;
		$length = strlen($data);
		$input = $pipes[0];
		$deadline = microtime(true) + 60;
		while (microtime(true) < $deadline) {
			$read = [$pipes[1]];
			$write = $input !== null ? [$input] : [];
			$except = null;
			if (stream_select($read, $write, $except, 1) === false) {
				break;
			}
			if ($write !== [] && $input !== null) {
				$written = fwrite($input, substr($data, $offset, 65536));
				$offset += is_int($written) ? $written : 0;
				if ($offset >= $length) {
					fclose($input);
					$input = null;
				}
			}
			if ($read !== []) {
				$chunk = fread($pipes[1], 65536);
				if ($chunk !== false) {
					$output .= $chunk;
				}
				if (feof($pipes[1])) {
					break;
				}
			}
		}
		if ($input !== null) {
			fclose($input);
		}
		fclose($pipes[1]);
		fclose($pipes[2]);
		if (proc_close($process) !== 0 || ($encrypt && $output === '')) {
			throw new InvalidArgumentException($encrypt ? 'Encryption failed.' : 'Wrong passphrase, or the settings file is damaged.');
		}
		return $output;
	}
}
