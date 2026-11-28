<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use InvalidArgumentException;

/* Enforce effective FreeBSD root at local native administration entry points. */
final class LocalAdministrator {
	public static function requireFreeBsd(): void {
		if (PHP_OS === 'FreeBSD') {
			$user = CommandOutput::read(['/usr/bin/id', '-u']);
			if ($user->exitCode === 0 && trim($user->stdout) === '0') {
				return;
			}
		}
		throw new InvalidArgumentException('Local FreeBSD administrator access is required.');
	}
}
