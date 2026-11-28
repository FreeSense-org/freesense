<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network;

use FreeSense\System\CommandOutput;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\SystemInfo;

/** Confirm a managed mDNS listener and its configured interface memberships. */
final class MdnsSockets {
	public static function ready(int $pid, string $family, array $devices, ?string $user = null, NetworkFacts $facts = new SystemInfo()): bool {
		$seen = [];
		foreach ([...$facts->sockets('inet'), ...$facts->sockets('inet6')] as $socket) {
			if ($socket['listening'] === true && str_starts_with($socket['proto'], 'udp') && $socket['local']['port'] === 5353
				&& ($user === null || $socket['user'] === $user) && $socket['pid'] === $pid) {
				$seen[$socket['proto']] = true;
			}
		}
		$listening = match ($family) {
			'ipv4' => isset($seen['udp4']) && !isset($seen['udp6']),
			'ipv6' => isset($seen['udp6']) && !isset($seen['udp4']),
			'both' => isset($seen['udp4'], $seen['udp6']),
			default => false,
		};
		if (!$listening) {
			return false;
		}
		foreach ($devices as $device) {
			$groups = CommandOutput::read(['/usr/sbin/ifmcstat', '-i', $device], 65536);
			if ($groups->exitCode !== 0 || !self::joined($groups->stdout, $family)) {
				return false;
			}
		}
		return true;
	}

	/** ifmcstat retains an undefined entry briefly after the last any-source listener leaves. */
	public static function joined(string $listing, string $family): bool {
		$v4 = preg_match('/^\h*group 224\.0\.0\.251\h+mode exclude(?:\h|$)/m', $listing) === 1;
		$v6 = preg_match('/^\h*group ff02::fb(?:%[a-zA-Z0-9_.-]+)?(?:\h+scopeid\h+0x[0-9a-f]+)?\h+mode exclude(?:\h|$)/mi', $listing) === 1;
		return match ($family) {
			'ipv4' => $v4,
			'ipv6' => $v6,
			'both' => $v4 && $v6,
			default => false,
		};
	}
}
