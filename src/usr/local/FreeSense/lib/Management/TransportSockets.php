<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Management;

use FreeSense\System\CommandOutput;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;

/** Keep management Unix socket names root-owned, and verify kernel ownership before reuse or removal. */
final readonly class TransportSockets {
	/** @param string $group the group of the worker's clients: the web server of the management listener, or another listener's account */
	public function __construct(private string $directory, private NetworkFacts $facts = new SystemInfo(), private string $group = 'www') {}

	public function start(SupervisedDaemon $worker, string $name): void {
		$path = $this->directory . '/' . $name;
		$previous = umask(0077);
		try {
			$listener = stream_socket_server('unix://' . $path);
		} finally {
			umask($previous);
		}
		if ($listener === false) {
			throw new RuntimeException('The management worker socket is unavailable.');
		}
		try {
			if (!chgrp($path, $this->group) || !chmod($path, 0660)) {
				throw new RuntimeException('Could not protect the management worker socket.');
			}
			$worker->start(fn (int $pid): bool => $this->ready($name, $pid, $this->group), $listener);
		} finally {
			fclose($listener);
		}
	}

	public function ready(string $name, int $pid, string $group): bool {
		$path = $this->directory . '/' . $name;
		clearstatcache(true, $path);
		return file_exists($path) && $this->socketFile($path, $group) && in_array((string)$pid, $this->owners($path), true);
	}

	public function remove(string $name, string $group): void {
		$path = $this->directory . '/' . $name;
		clearstatcache(true, $path);
		if (!file_exists($path) && !is_link($path)) {
			return;
		}
		if (!$this->socketFile($path, $group) || $this->owners($path) !== [] || !unlink($path)) {
			throw new RuntimeException('A management socket has unexpected ownership or is still listening.');
		}
	}

	public function removeProof(string $name, string $user): void {
		$path = $this->directory . '/' . $name;
		clearstatcache(true, $path);
		if (!file_exists($path) && !is_link($path)) {
			return;
		}
		$stat = lstat($path);
		if (!$stat || $stat['uid'] !== self::identity('-u', $user) || $stat['mode'] !== 0100400 || $stat['nlink'] !== 1 || !unlink($path)) {
			throw new RuntimeException('The management worker proof has unexpected ownership.');
		}
	}

	private function socketFile(string $path, string $group): bool {
		$stat = lstat($path);
		return $stat !== false && $stat['mode'] === 0140660 && $stat['uid'] === 0 && $stat['gid'] === self::identity('-g', $group);
	}

	private static function identity(string $option, string $name): int {
		$result = CommandOutput::read(['/usr/bin/id', $option, $name], 64);
		if ($result->exitCode !== 0 || !preg_match('/^[1-9][0-9]*$/D', trim($result->stdout))) {
			throw new RuntimeException('A management service identity is unavailable.');
		}
		return (int)trim($result->stdout);
	}

	private function owners(string $path): array {
		$owners = [];
		foreach ($this->facts->sockets('unix') as $socket) {
			if ($socket['connected'] === false && $socket['local'] === $path) {
				$owners[] = (string)$socket['pid'];
			}
		}
		return $owners;
	}
}
