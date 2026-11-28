<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use Closure;
use FreeSense\System\CommandOutput;
use RuntimeException;

/** One privileged process accepts each worker's operations on a separately owned and authenticated socket. */
final readonly class ManagementReadService {
	public function __construct(private string $directory = ManagementReadChannel::DIRECTORY,
		private string $worker = 'fscgi', private string $liveWorker = 'fslive') {}

	public function run(Closure $protectedRead, ?Closure $control = null): never {
		if ($this->id('-u') !== '0' || realpath($this->directory) !== $this->directory || fileowner($this->directory) !== 0
			|| (fileperms($this->directory) & 0777) !== 0755) {
			throw new RuntimeException('Invalid management reader ownership.');
		}
		umask(0077);
		$endpoints = [];
		$owned = [];
		try {
			$http = $this->listen($this->worker, 'read.sock', 'peer.key', $owned);
			$endpoints[(int)$http['socket']] = $http + ['serve' => ManagementReadChannel::serve(...), 'dispatch' => $protectedRead];
			if ($control !== null) {
				$live = $this->listen($this->liveWorker, 'live-control.sock', 'live-peer.key', $owned);
				$endpoints[(int)$live['socket']] = $live + ['serve' => ManagementReadChannel::serveControl(...), 'dispatch' => $control];
				if ($live['uid'] === $http['uid'] || $live['gid'] === $http['gid']) {
					throw new RuntimeException('The management workers require separate private accounts.');
				}
			}
			while (true) {
				$read = array_column($endpoints, 'socket');
				$write = $error = null;
				if (@stream_select($read, $write, $error, null) === false) {
					throw new RuntimeException('The management listener closed.');
				}
				foreach ($read as $socket) {
					$client = @stream_socket_accept($socket, 0);
					if ($client === false) {
						continue;
					}
					$endpoint = $endpoints[(int)$socket];
					try {
						($endpoint['serve'])($client, $endpoint['key'], $endpoint['dispatch']);
					} catch (\Throwable) {
						// An incomplete or oversized packet can end only the connection that supplied it.
					} finally {
						fclose($client);
					}
				}
			}
		} finally {
			foreach ($endpoints as $endpoint) {
				fclose($endpoint['socket']);
			}
			foreach ($owned as $path => $created) {
				clearstatcache(true, $path);
				$node = @lstat($path);
				if ($node !== false && $node['dev'] === $created['dev'] && $node['ino'] === $created['ino']) {
					@unlink($path);
				}
			}
		}
	}

	private function listen(string $worker, string $socketName, string $keyName, array &$owned): array {
		$uid = $this->id('-u', $worker);
		$gid = $this->id('-g', $worker);
		if (!ctype_digit($uid) || !ctype_digit($gid) || $uid === '0' || $gid === '0' || $this->id('-gn', $worker) !== $worker) {
			throw new RuntimeException('Invalid management worker account.');
		}
		$socket = $this->directory . '/' . $socketName;
		$keyFile = $this->directory . '/' . $keyName;
		if (@lstat($socket) !== false) {
			throw new RuntimeException('A management endpoint already exists.');
		}
		$key = random_bytes(32);
		$file = @fopen($keyFile, 'xb');
		if ($file === false) {
			throw new RuntimeException('A private management proof could not be created.');
		}
		try {
			$owned[$keyFile] = fstat($file);
			if (fwrite($file, $key) !== 32 || !fflush($file) || !chmod($keyFile, 0400) || !chown($keyFile, (int)$uid)) {
				throw new RuntimeException('A private management proof could not be initialized.');
			}
			clearstatcache(true, $keyFile);
			if (fileowner($keyFile) !== (int)$uid || (fileperms($keyFile) & 0777) !== 0400) {
				throw new RuntimeException('Invalid management worker proof ownership.');
			}
		} finally {
			fclose($file);
		}
		$listener = @stream_socket_server('unix://' . $socket);
		if ($listener === false) {
			throw new RuntimeException('The management endpoint could not be opened.');
		}
		$owned[$socket] = lstat($socket);
		if (!chgrp($socket, (int)$gid) || !chmod($socket, 0660)) {
			fclose($listener);
			throw new RuntimeException('The management endpoint could not be secured.');
		}
		clearstatcache(true, $socket);
		if (fileowner($socket) !== 0 || filegroup($socket) !== (int)$gid || (fileperms($socket) & 0777) !== 0660) {
			fclose($listener);
			throw new RuntimeException('Invalid management endpoint ownership.');
		}
		return ['socket' => $listener, 'key' => $key, 'uid' => $uid, 'gid' => $gid];
	}

	private function id(string $option, ?string $account = null): string {
		$query = CommandOutput::read(array_values(array_filter(['/usr/bin/id', $option, $account],
			static fn(?string $value): bool => $value !== null)), 128);
		if ($query->exitCode !== 0 || trim($query->stdout) === '') {
			throw new RuntimeException('The management worker account is unavailable.');
		}
		return trim($query->stdout);
	}
}
