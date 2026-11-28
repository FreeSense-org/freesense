<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Console;

use FreeSense\System\CommandOutput;
use FreeSense\System\LocalAdministrator;
use RuntimeException;

/* Proof that a console action runs on the fixed physical device (video or serial), not on a forwarded or substituted terminal. */
final class PhysicalTerminal {
	/** @param resource $tty */
	public static function require($tty, string $device): void {
		LocalAdministrator::requireFreeBsd();
		$terminal = fstat($tty);
		clearstatcache(true, $device);
		$node = lstat($device);
		if (!$terminal || !$node || ($node['mode'] & 0170000) !== 0020000 || !stream_isatty($tty)
			|| $terminal['dev'] !== $node['dev'] || $terminal['ino'] !== $node['ino'] || $terminal['rdev'] !== $node['rdev']) {
			throw new RuntimeException('The opened terminal must match the fixed physical device.');
		}
		$trusted = $node['uid'] === 0 && ($node['mode'] & 0022) === 0;
		if (!$trusted && $device === '/dev/cuau0' && ($node['mode'] & 0007) === 0) {
			// FreeBSD gives the serial callout node to uucp:dialer. The video console requires root ownership.
			$uucp = CommandOutput::read(['/usr/bin/id', '-u', 'uucp'], 32);
			$dialer = CommandOutput::read(['/usr/bin/getent', 'group', 'dialer'], 4096);
			$trusted = $uucp->exitCode === 0 && $dialer->exitCode === 0 && trim($uucp->stdout) === (string)$node['uid']
				&& preg_match('/\Adialer:[^:\r\n]*:([0-9]+)(?::[^\r\n]*)?\z/', trim($dialer->stdout), $group)
				&& $group[1] === (string)$node['gid'];
		}
		if (!$trusted) {
			throw new RuntimeException('Unexpected physical terminal owner or permissions.');
		}
	}
}
