<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\RemoteBackup;

use Closure;

/**
 * SFTP with the base system sftp(1) in batch mode: an Ed25519 key generated on the firewall, and the server host key the
 * operator confirmed, pinned through a private known_hosts file.
 */
final readonly class SftpStorage implements RemoteStorage {
	private const string ALIAS = 'freesense-remote-backup-target';
	private Closure $run;

	/**
	 * @param array<string,mixed> $target
	 * @param ?Closure(list<string>,string): array{0:int,1:string,2:string} $run argv and working directory; exit code, stdout, stderr
	 */
	public function __construct(private array $target, ?Closure $run = null) {
		$this->run = $run ?? self::exec(...);
	}

	public function put(string $name, string $data): void {
		$this->session(['put upload "' . self::name($name) . '"'], static function (string $directory) use ($data): void {
			file_put_contents("$directory/upload", $data);
		});
	}

	public function get(string $name): string {
		$data = false;
		$this->session(['get "' . self::name($name) . '" download'], null, static function (string $directory) use (&$data): void {
			$data = @file_get_contents("$directory/download", length: RemoteHttp::MAX_BYTES);
		});
		return $data === false ? throw new RemoteFailure('The downloaded file could not be read.') : $data;
	}

	public function delete(string $name): void {
		$this->session(['rm "' . self::name($name) . '"']);
	}

	public function names(): array {
		return self::parse($this->session(['ls -1a']));
	}

	/** Names of batch `ls -1a` output; sftp echoes each command as "sftp> ...". @return list<string> */
	public static function parse(string $output): array {
		$names = [];
		foreach (explode("\n", $output) as $line) {
			$line = rtrim($line, "\r");
			$name = $line === '' || str_starts_with($line, 'sftp>') ? '' : basename($line);
			if ($name !== '' && $name !== '.' && $name !== '..') {
				$names[] = $name;
			}
		}
		return $names;
	}

	/** The OpenSSH "SHA256:..." fingerprint of "type base64 [comment]", or null when it is not a public key. */
	public static function fingerprint(string $line): ?string {
		$parts = preg_split('/\s+/', trim($line));
		if (count($parts) < 2 || preg_match('/\A(?:ssh-(?:ed25519|rsa)|ecdsa-sha2-nistp(?:256|384|521))\z/D', $parts[0]) !== 1) {
			return null;
		}
		$blob = base64_decode($parts[1], true);
		if ($blob === false || strlen($blob) < 20 || substr($blob, 4, unpack('N', substr($blob, 0, 4))[1]) !== $parts[0]) {
			return null;
		}
		return 'SHA256:' . rtrim(base64_encode(hash('sha256', $blob, true)), '=');
	}

	/** @return array{private:string,public:string} */
	public static function keypair(string $comment, ?Closure $run = null): array {
		return self::inPrivate(static function (string $directory) use ($comment, $run): array {
			[$code] = ($run ?? self::exec(...))(['/usr/bin/ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', $comment, '-f', "$directory/key"], $directory);
			if ($code !== 0 || !is_file("$directory/key") || !is_file("$directory/key.pub")) {
				throw new RemoteFailure('Could not generate an SSH key pair.');
			}
			return ['private' => (string)file_get_contents("$directory/key"), 'public' => trim((string)file_get_contents("$directory/key.pub"))];
		});
	}

	/** The server's host keys for the operator to compare, strongest type first. @return list<array{key:string,fingerprint:string}> */
	public static function scan(string $host, int $port, ?Closure $run = null): array {
		[, $output, $error] = self::inPrivate(static fn(string $directory): array =>
			($run ?? self::exec(...))(['/usr/bin/ssh-keyscan', '-T', '10', '-p', (string)$port, '-t', 'ed25519,ecdsa,rsa', '--', $host], $directory));
		$keys = [];
		foreach (explode("\n", $output) as $line) {
			$parts = preg_split('/\s+/', trim($line));
			if (str_starts_with($line, '#') || count($parts) < 3 || ($fingerprint = self::fingerprint("$parts[1] $parts[2]")) === null) {
				continue;
			}
			$keys[] = ['key' => "$parts[1] $parts[2]", 'fingerprint' => $fingerprint];
		}
		$rank = static fn(array $key): int => str_starts_with($key['key'], 'ssh-ed25519') ? 0 : (str_starts_with($key['key'], 'ecdsa-') ? 1 : 2);
		usort($keys, static fn(array $a, array $b): int => $rank($a) <=> $rank($b));
		if ($keys === []) {
			$reason = trim((string)preg_replace('/^#.*$/m', '', $error));
			throw new RemoteFailure($reason === '' ? 'No SSH host key was returned. Check the host, port and firewall rules.' : substr($reason, 0, 200));
		}
		return $keys;
	}

	/** A name in a batch line: our own names and probes only, so nothing can end the quoted string. */
	private static function name(string $name): string {
		if (preg_match('/\A[A-Za-z0-9._-]{1,200}\z/D', $name) !== 1) {
			throw new RemoteFailure('Unsafe file name.');
		}
		return $name;
	}

	private function session(array $commands, ?Closure $stage = null, ?Closure $collect = null): string {
		$target = $this->target;
		if ($target['sftp_hostkey'] === '' || $target['sftp_privkey'] === '') {
			throw new RemoteFailure('Trust the server host key first.');
		}
		return self::inPrivate(function (string $directory) use ($target, $commands, $stage, $collect): string {
			file_put_contents("$directory/id", (string)base64_decode($target['sftp_privkey'], true));
			chmod("$directory/id", 0600);
			file_put_contents("$directory/known_hosts", self::ALIAS . ' ' . trim($target['sftp_hostkey']) . "\n");
			if ($stage !== null) {
				$stage($directory);
			}
			$path = trim($target['sftp_path']);
			file_put_contents("$directory/batch", ($path === '' ? '' : 'cd "' . $path . "\"\n") . implode("\n", $commands) . "\n");
			$host = str_contains($target['sftp_host'], ':') ? '[' . $target['sftp_host'] . ']' : $target['sftp_host'];
			$argv = ['/usr/bin/sftp', '-b', "$directory/batch", '-F', '/dev/null', '-P', (string)(int)$target['sftp_port'], '-i', "$directory/id"];
			foreach (['IdentitiesOnly=yes', 'BatchMode=yes', 'PasswordAuthentication=no', 'KbdInteractiveAuthentication=no', 'StrictHostKeyChecking=yes',
				"UserKnownHostsFile=$directory/known_hosts", 'GlobalKnownHostsFile=/dev/null', 'HostKeyAlias=' . self::ALIAS, 'ConnectTimeout=15',
				'ServerAliveInterval=15', 'ServerAliveCountMax=4', 'LogLevel=ERROR', 'User=' . $target['sftp_username']] as $option) {
				array_push($argv, '-o', $option);
			}
			[$code, $output, $error] = ($this->run)([...$argv, '--', $host], $directory);
			if ($code !== 0) {
				throw new RemoteFailure(match (true) {
					stripos($error, 'Host key verification failed') !== false || stripos($error, 'IDENTIFICATION HAS CHANGED') !== false
						=> 'The server host key does not match the trusted key.',
					stripos($error, 'Permission denied') !== false
						=> 'The server rejected the firewall\'s SSH key. Add the public key of this target to ~/.ssh/authorized_keys.',
					trim($error) !== '' => substr(trim($error), 0, 300),
					default => "sftp exited with code $code.",
				});
			}
			if ($collect !== null) {
				$collect($directory);
			}
			return $output;
		});
	}

	/** Run in a private temporary directory that is removed afterwards. */
	private static function inPrivate(Closure $operation): mixed {
		$directory = sys_get_temp_dir() . '/fs-remote-' . bin2hex(random_bytes(8));
		if (!mkdir($directory, 0700)) {
			throw new RemoteFailure('Could not create a temporary directory.');
		}
		try {
			return $operation($directory);
		} finally {
			foreach (array_diff(scandir($directory), ['.', '..']) as $file) {
				unlink("$directory/$file");
			}
			rmdir($directory);
		}
	}

	/** @return array{0:int,1:string,2:string} */
	private static function exec(array $argv, string $directory): array {
		$process = proc_open($argv, [0 => ['file', '/dev/null', 'r'], 1 => ['file', "$directory/.stdout", 'w'], 2 => ['file', "$directory/.stderr", 'w']],
			$pipes, $directory);
		if (!is_resource($process)) {
			return [127, '', 'could not start ' . $argv[0]];
		}
		$code = proc_close($process);
		return [$code, (string)file_get_contents("$directory/.stdout"), (string)file_get_contents("$directory/.stderr")];
	}
}
