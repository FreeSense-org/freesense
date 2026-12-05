<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Logs;

/** One readable log: a fixed file, never a path from a request. `settings` is the pinned `<syslog>` child with the per-log overrides. */
final readonly class LogDefinition {
	public const string SYSLOG = 'syslog';
	public const string LOGINS = 'logins';

	/**
	 * @param string $family `system`, `auth`, `service` (own tab) or `package`
	 * @param string $kind SYSLOG lines or LOGINS (the `last` listing of utx.log)
	 * @param bool $rawOnly the pinned page has only the raw view (OS Boot, OS Account Changes)
	 * @param bool $hidePpp the pinned raw view of System and DNS Resolver hid PPP lines
	 * @param bool $clearable Clear log is offered (a log file written by syslogd)
	 * @param bool $rotates the System writes this log's rotation rule from the saved size and retention (LocalLogFiles)
	 */
	public function __construct(public string $id, public string $label, public string $file, public string $settings, public string $family,
		public string $kind = self::SYSLOG, public bool $rawOnly = false, public bool $hidePpp = false, public bool $clearable = true, public bool $rotates = false) {}

	/** The formats the REST reader offers, as the pinned `GET /v1/logs`. */
	public function formats(): array {
		return $this->kind === self::LOGINS ? ['parsed'] : ($this->rawOnly ? ['raw'] : ['parsed', 'raw']);
	}
}
