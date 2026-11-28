<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\FilterLog;

use FreeSense\Network\Diagnostics\SnapshotCollector;
use UnexpectedValueException;

/** Project FreeBSD pfloghdr and IP headers to the bounded, positional filterlog CSV. */
final class FilterLogFrame {
	private const array REASONS = ['match', 'bad-offset', 'fragment', 'short', 'normalize', 'memory',
		'bad-timestamp', 'congestion', 'ip-option', 'proto-cksum', 'state-mismatch', 'state-insert',
		'state-limit', 'src-limit', 'synproxy', 'map-failed', 'translate'];

	public static function validReason(string $reason): bool {
		return in_array($reason,self::REASONS,true) || (preg_match('/^reason-(0|[1-9][0-9]{0,2})$/D',$reason,$parts) && (int)$parts[1] < 256);
	}

	public static function csv(string $packet, int $wire): string {
		if (strlen($packet) < 72 || strlen($packet) > 384 || strlen($packet) > $wire
			|| ord($packet[0]) !== 69) {
			throw new UnexpectedValueException('Invalid PFLOG header.');
		}
		$family = match (ord($packet[1])) { 2 => 4, 28 => 6, default => 0 };
		$action = match (ord($packet[2])) { 0 => 'pass', 1 => 'block', default => 'action-' . ord($packet[2]) };
		$reason = ord($packet[3]);
		$interface = self::name($packet, 4);
		$anchor = self::name($packet, 20);
		$direction = match (ord($packet[60])) { 1 => 'in', 2 => 'out', default => '' };
		if ($direction === '' || !SnapshotCollector::validDevice($interface)
			|| !preg_match('~\A[A-Za-z0-9_./:-]{0,16}\z~D', $anchor)) {
			throw new UnexpectedValueException('Invalid PFLOG interface, direction or anchor.');
		}
		[$rule, $sub] = array_values(unpack('N2', $packet, 36));
		$tracker = unpack('N', $packet, 64)[1];
		$meta = [$rule, $sub === 0xffffffff ? '' : $sub, $anchor, $tracker, $interface,
			self::REASONS[$reason] ?? 'reason-' . $reason, $action, $direction, $family];
		$ip = substr($packet, 72);
		$fields = FilterLogIp::fields($family, $ip, $wire - 72);
		return implode(',', [...$meta, ...$fields]);
	}

	private static function name(string $packet, int $offset): string {
		$name = substr($packet, $offset, 16);
		return substr($name, 0, strcspn($name, "\0"));
	}
}
