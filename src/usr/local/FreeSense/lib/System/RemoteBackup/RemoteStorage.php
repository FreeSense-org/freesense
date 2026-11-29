<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\RemoteBackup;

/** One remote backup target. Every operation throws RemoteFailure with a short operator-facing reason. */
interface RemoteStorage {
	public function put(string $name, string $data): void;

	/** @return list<string> file names, not directories */
	public function names(): array;

	public function get(string $name): string;

	public function delete(string $name): void;
}
