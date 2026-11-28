<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\PppServer;

use InvalidArgumentException;

/**
 * Status > System Logs > PPPoE/L2TP Server (pinned status_logs_vpn.php): the login records the session scripts write to
 * local3 (`/var/log/vpn.log`) and the service logs of the two servers (`poes.log`, `l2tps.log`, mpd5's syslog identities).
 * Newest first, bounded to the end of the current file.
 */
final readonly class PppLogs {
	public const array VIEWS = ['pppoe-logins' => ['vpn.log', 'poes'], 'pppoe-service' => ['poes.log', null],
		'l2tp-logins' => ['vpn.log', 'l2tps'], 'l2tp-service' => ['l2tps.log', null]];
	private const int TAIL = 262144;

	public function __construct(private string $directory = '/var/log') {}

	/** @return array{view:string,rows:list<array<string,string>>,available:bool} */
	public function read(string $view, int $limit = 500, string $filter = ''): array {
		if (!isset(self::VIEWS[$view]) || $limit < 1 || $limit > 2000 || strlen($filter) > 64) {
			throw new InvalidArgumentException('Unknown PPP log view.');
		}
		[$file, $kind] = self::VIEWS[$view];
		$path = $this->directory . '/' . $file;
		if (!is_file($path) || is_link($path)) {
			return ['view' => $view, 'rows' => [], 'available' => false];
		}
		$size = filesize($path) ?: 0;
		$handle = fopen($path, 'rb');
		if ($handle === false) {
			return ['view' => $view, 'rows' => [], 'available' => false];
		}
		try {
			fseek($handle, max(0, $size - self::TAIL));
			$text = (string)stream_get_contents($handle, self::TAIL);
		} finally {
			fclose($handle);
		}
		$lines = preg_split('/\R/', $text, -1, PREG_SPLIT_NO_EMPTY) ?: [];
		if ($size > self::TAIL) {
			array_shift($lines);
		}
		$rows = [];
		foreach (array_reverse($lines) as $line) {
			$row = self::parse($line);
			if ($row === null) {
				continue;
			}
			if ($kind !== null) {
				if (preg_match('/\AINFO (login|logout),' . $kind . ',([^,]*),(.*)\z/', $row['message'], $m) !== 1) {
					continue;
				}
				$row = ['time' => $row['time'], 'action' => $m[1], 'ip' => $m[2], 'user' => $m[3]];
			}
			if ($filter !== '' && stripos(implode(' ', $row), $filter) === false) {
				continue;
			}
			$rows[] = $row;
			if (count($rows) >= $limit) {
				break;
			}
		}
		return ['view' => $view, 'rows' => $rows, 'available' => true];
	}

	/** RFC 3164 (`Nov 27 17:00:00 host prog[pid]: text`) or RFC 5424 lines; the message stays plain text. */
	public static function parse(string $line): ?array {
		$line = (string)preg_replace('/[\x00-\x08\x0b-\x1f\x7f]/', '', $line);
		if (preg_match('/\A([A-Z][a-z]{2} [ 0-9][0-9] [0-9:]{8}) \S+ ([^:\[ ]+)(?:\[([0-9]+)\])?: ?(.*)\z/', $line, $m) === 1) {
			return ['time' => $m[1], 'process' => $m[2], 'pid' => $m[3], 'message' => $m[4]];
		}
		if (preg_match('/\A<?[0-9]*>?1 (\S+) \S+ (\S+) (\S+) \S+ (?:-|\[.*?\]) ?(.*)\z/', $line, $m) === 1) {
			return ['time' => $m[1], 'process' => $m[2], 'pid' => $m[3] === '-' ? '' : $m[3], 'message' => $m[4]];
		}
		return null;
	}
}
