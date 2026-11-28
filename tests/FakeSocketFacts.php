<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\System\Native\NetworkFacts;

/** Synthetic socket facts for tests: set rows per family. Routes and neighbours are not faked. */
final class FakeSocketFacts implements NetworkFacts {
	/** @var array<string,list<array<string,mixed>>> */
	public array $sockets = [];
	/** @var list<string> families asked for, in order */
	public array $asked = [];
	public bool $fail = false;

	/** One inet or inet6 row as the helper reports it; an empty address is a wildcard. */
	public static function row(string $user, string $command, int $pid, int $fd, string $proto, string $address, int $port, string $peer = '', int $peerPort = 0): array {
		return ['user' => $user, 'command' => $command, 'pid' => $pid, 'fd' => $fd, 'proto' => $proto, 'local' => ['address' => $address, 'port' => $port],
			'foreign' => ['address' => $peer, 'port' => $peerPort], 'listening' => $peerPort === 0];
	}

	/** One unix row: the local value is the path. */
	public static function unix(string $user, string $command, int $pid, int $fd, string $path, bool $connected = false, string $proto = 'stream'): array {
		return ['user' => $user, 'command' => $command, 'pid' => $pid, 'fd' => $fd, 'proto' => $proto, 'local' => $path, 'foreign' => '', 'connected' => $connected];
	}

	public function sockets(string $family): array {
		$this->asked[] = $family;
		$this->fail && throw new RuntimeException('The system query was refused or failed.');
		return $this->sockets[$family] ?? [];
	}

	public function routes(string $family, ?int $fib = null): array {
		throw new LogicException('Routes are not faked.');
	}

	public function neighbours(string $family): array {
		throw new LogicException('Neighbours are not faked.');
	}

	public function bpf(): array {
		throw new LogicException('BPF is not faked.');
	}

	public function wlanStations(string $device): array {
		throw new LogicException('Stations are not faked.');
	}
}
