<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ssh;

use InvalidArgumentException;

/** The secure shell choices of System > Advanced > Admin Access. `authentication` keeps the pinned `sshdkeyonly` values. */
final readonly class SshdSettings {
	public const string PASSWORD_OR_KEY = 'disabled';
	public const string KEY_ONLY = 'enabled';
	public const string BOTH = 'both';
	public const array AUTHENTICATION = [self::PASSWORD_OR_KEY, self::KEY_ONLY, self::BOTH];
	public const int DEFAULT_PORT = 22;

	public function __construct(public bool $enabled, public int $port = self::DEFAULT_PORT,
		public string $authentication = self::PASSWORD_OR_KEY, public bool $agentForwarding = false) {
		if ($port < 1 || $port > 65535 || !in_array($authentication, self::AUTHENTICATION, true)) {
			throw new InvalidArgumentException('Invalid secure shell settings.');
		}
	}
}
