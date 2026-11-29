<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

/** The receiving node's firewall, as far as the configuration sync needs it. */
interface HaPolicyGate {
	/**
	 * Whether this firewall runs exactly what its configuration holds. The fingerprint names the saved policy,
	 * `previous` the generation a rollback would restore.
	 * @return array{clean:bool,fingerprint:string,active:?string,previous:?string}
	 */
	public function state(): array;

	/**
	 * Activate the saved policy, as "Apply Changes" does.
	 * @return array{sha:string,previous:?string} the running generation and the one it replaced (null: nothing changed)
	 */
	public function activate(): array;

	/** Put the replaced generation back. */
	public function rollback(string $sha, string $previous): void;
}
