<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Management;

use FreeSense\Network\IpLiteral;
use FreeSense\System\CommandOutput;
use FreeSense\System\Certificates\ServerChain;
use FreeSense\System\PrivateServiceState;
use RuntimeException;

/** A persistent, console-pinned self-signed certificate for one static LAN IPv4 address. */
final readonly class ServerCertificate {
	private function __construct(public string $certificate, public string $key, public string $fingerprint) {}

	public static function forAddress(string $directory, string $address, bool $create = false): self {
		$ip = IpLiteral::parse($address);
		if ($ip === null || !$ip->isIpv4Unicast() || $ip->prefix !== null) {
			throw new \InvalidArgumentException('The TLS identity requires a literal unicast LAN IPv4 address.');
		}
		if (!$create && !is_dir($directory)) {
			throw new RuntimeException('The private TLS identity is unavailable.');
		}
		$state = new PrivateServiceState($directory);
		return $state->exclusive(static function () use ($directory, $address, $create): self {
			$pair = $directory . '/' . $address;
			if ($create && !file_exists($pair) && !is_link($pair)) {
				self::generate($directory, $pair, $address);
			}
			if (!is_dir($pair) || realpath($pair) !== $pair || fileowner($pair) !== 0 || (fileperms($pair) & 0777) !== 0700) {
				throw new RuntimeException('The private TLS identity is unavailable.');
			}
			$cert = "$pair/cert.pem";
			$key = "$pair/key.pem";
			foreach ([$cert, $key] as $file) {
				$stat = lstat($file);
				if (!$stat || $stat['mode'] !== 0100600 || $stat['uid'] !== 0 || $stat['nlink'] !== 1) {
					throw new RuntimeException('TLS material requires private root-owned files.');
				}
			}
			$certKey = self::openssl(['x509', '-in', $cert, '-pubkey', '-noout']);
			if (!hash_equals($certKey, self::openssl(['pkey', '-in', $key, '-pubout', '-passin', 'pass:']))
				|| trim(self::openssl(['x509', '-in', $cert, '-noout', '-checkip', $address])) !== "IP $address does match certificate") {
				throw new RuntimeException('The TLS key or address differs from its certificate.');
			}
			self::openssl(['x509', '-in', $cert, '-checkend', '0', '-noout']);
			$output = self::openssl(['x509', '-in', $cert, '-sha256', '-fingerprint', '-noout']);
			if (!preg_match('/^sha256 Fingerprint=((?:[a-f0-9]{2}:){31}[a-f0-9]{2})$/iD', trim($output), $match)) {
				throw new RuntimeException('Could not verify the TLS certificate fingerprint.');
			}
			return new self($cert, $key, strtolower(str_replace(':', '', $match[1])));
		});
	}

	/**
	 * A certificate of the certificate manager (chain and key) as the WebUI identity. It is written to its own private pair
	 * directory named after the entry, so choosing another certificate changes the listener configuration and a renewed one
	 * only replaces the files. Refused when the key does not belong to the certificate or the certificate has expired.
	 */
	public static function managed(string $directory, string $refid, string $chain, string $key): self {
		if (preg_match('/\A[a-f0-9]{13}\z/', $refid) !== 1) {
			throw new \InvalidArgumentException('A certificate reference is required.');
		}
		$problem = ServerChain::leafProblem($chain, time());
		if ($problem !== null) throw new RuntimeException($problem);
		$state = new PrivateServiceState($directory);
		return $state->exclusive(static function () use ($directory, $refid, $chain, $key): self {
			$pair = $directory . '/managed-' . $refid;
			if (!is_dir($pair) && !@mkdir($pair, 0700) && !is_dir($pair)) {
				throw new RuntimeException('Could not create the private TLS identity.');
			}
			if (is_link($pair) || realpath($pair) !== $pair || fileowner($pair) !== 0 || (fileperms($pair) & 0777) !== 0700) {
				throw new RuntimeException('The private TLS identity is unavailable.');
			}
			foreach (['cert.pem' => $chain, 'key.pem' => $key] as $name => $contents) {
				$path = "$pair/$name";
				if (!is_file($path) || is_link($path) || file_get_contents($path) !== $contents) {
					\FreeSense\Config\PrivateFile::replace($path, rtrim($contents) . "\n");
				}
			}
			$cert = "$pair/cert.pem";
			$private = "$pair/key.pem";
			foreach ([$cert, $private] as $file) {
				$stat = lstat($file);
				if (!$stat || $stat['mode'] !== 0100600 || $stat['uid'] !== 0 || $stat['nlink'] !== 1) {
					throw new RuntimeException('TLS material requires private root-owned files.');
				}
			}
			if (!hash_equals(self::openssl(['x509', '-in', $cert, '-pubkey', '-noout']), self::openssl(['pkey', '-in', $private, '-pubout', '-passin', 'pass:']))) {
				throw new RuntimeException('The TLS key differs from its certificate.');
			}
			self::openssl(['x509', '-in', $cert, '-checkend', '0', '-noout']);
			$output = self::openssl(['x509', '-in', $cert, '-sha256', '-fingerprint', '-noout']);
			if (!preg_match('/^sha256 Fingerprint=((?:[a-f0-9]{2}:){31}[a-f0-9]{2})$/iD', trim($output), $match)) {
				throw new RuntimeException('Could not verify the TLS certificate fingerprint.');
			}
			return new self($cert, $private, strtolower(str_replace(':', '', $match[1])));
		});
	}

	private static function openssl(array $arguments): string {
		$result = CommandOutput::read(['/usr/bin/openssl', ...$arguments], 8192);
		if ($result->exitCode !== 0) {
			throw new RuntimeException('OpenSSL could not verify or create the local TLS identity.');
		}
		return $result->stdout;
	}

	private static function generate(string $directory, string $pair, string $address): void {
		$temp = $directory . '/.new-' . bin2hex(random_bytes(12));
		if (!mkdir($temp, 0700)) {
			throw new RuntimeException('Could not stage the local TLS identity.');
		}
		try {
			self::openssl(['req', '-x509', '-newkey', 'rsa:3072', '-noenc', '-sha256', '-days', '730',
				'-subj', '/CN=FreeSense LAN Management', '-addext', 'subjectAltName=IP:' . $address,
				'-addext', 'basicConstraints=critical,CA:FALSE', '-addext', 'extendedKeyUsage=serverAuth',
				'-keyout', "$temp/key.pem", '-out', "$temp/cert.pem"]);
			foreach (["$temp/key.pem", "$temp/cert.pem"] as $file) {
				if (!chmod($file, 0600)) {
					throw new RuntimeException('Could not protect TLS material.');
				}
				self::sync($file);
			}
			self::sync($temp);
			if (!rename($temp, $pair)) {
				throw new RuntimeException('Could not install the local TLS identity.');
			}
			self::sync($directory);
		} finally {
			if (is_dir($temp)) {
				foreach (["$temp/key.pem", "$temp/cert.pem"] as $file) {
					if (file_exists($file)) {
						unlink($file);
					}
				}
				rmdir($temp);
			}
		}
	}

	private static function sync(string $path): void {
		$file = fopen($path, 'rb');
		try {
			if ($file === false || !fsync($file)) {
				throw new RuntimeException('Could not persist the complete TLS identity.');
			}
		} finally {
			if (is_resource($file)) {
				fclose($file);
			}
		}
	}
}
