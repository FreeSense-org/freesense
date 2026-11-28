<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\System\Native\ProcessFacts;

/** Synthetic process facts for tests: add rows with process(), holders and pidfiles by path. A holder row is ['pid','fd','comm','user','flags']
 * (flags: r, w, a); use holder() to add one. */
final class FakeProcessFacts implements ProcessFacts {
	/** @var list<array<string,mixed>> */
	public array $processes = [];
	/** @var array<string,list<array<string,mixed>>> */
	public array $holders = [];
	/** @var array<string,array{pid:int,locked:bool,uid:int}|null> */
	public array $pidfiles = [];
	public bool $fail = false;

	/** @param array<string,mixed> $fields */
	public function process(int $pid, string $comm, array $fields = []): self {
		$row = $fields + ['pid' => $pid, 'ppid' => 1, 'uid' => 0, 'user' => 'root', 'jid' => 0, 'state' => 'S', 'comm' => $comm, 'path' => '', 'start' => 0, 'args' => [$comm]];
		$this->processes[] = $row + ['ruid' => $row['uid'], 'real_user' => $row['user']];
		return $this;
	}

	/** Record one descriptor of a process on a file; flags is the open mode such as 'r' or 'rw'. */
	public function holder(string $path, int $pid, string $comm, string $flags, int $fd = 3, string $user = 'root'): self {
		$this->holders[$path][] = ['pid' => $pid, 'fd' => $fd, 'comm' => $comm, 'user' => $user, 'flags' => $flags];
		return $this;
	}

	public function processes(): array {
		$this->fail && throw new RuntimeException('The system query was refused or failed.');
		return $this->processes;
	}

	public function holders(string $path): array {
		$this->fail && throw new RuntimeException('The system query was refused or failed.');
		return $this->holders[$path] ?? [];
	}

	public function pidfile(string $path): ?array {
		$this->fail && throw new RuntimeException('The system query was refused or failed.');
		return $this->pidfiles[$path] ?? null;
	}
}
