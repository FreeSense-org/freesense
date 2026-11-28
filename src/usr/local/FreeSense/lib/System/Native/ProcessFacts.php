<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\System\Native;

/* Process facts from the kernel, replacing ps, pgrep, procstat and fstat text. */
interface ProcessFacts {
	/**
	 * Every process: pid, ppid, uid, user, jid, state, comm, path, start, args (list of strings).
	 * @return list<array<string,mixed>>
	 */
	public function processes(): array;

	/**
	 * Processes that hold the file open: pid, fd, comm, user (holder's effective user) and flags (open mode: r read, w write, a append). The path
	 * must be an absolute path below /var or /tmp.
	 * @return list<array<string,mixed>>
	 */
	public function holders(string $path): array;

	/**
	 * The pid recorded in a /var/run pidfile and whether a daemon holds its lock; null when the file does not exist.
	 * @return array{pid:int,locked:bool,uid:int}|null
	 */
	public function pidfile(string $path): ?array;
}
