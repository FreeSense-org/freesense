<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Logs;

/** One log line split into time, process, pid and message. Pure: a string in, a record out. */
final class SyslogLine {
	/**
	 * Understands the `bsd` and `rfc3164` file format (`Nov 27 17:00:00 host prog[pid]: text`) and `rfc5424`. A line without a syslog
	 * header (Kea's own timestamp, dmesg, account records) keeps its whole text as the message.
	 * @return array{time:string,process:string,pid:string,message:string}
	 */
	public static function parse(string $line): array {
		$line = self::clean($line);
		if (preg_match('/\A([A-Z][a-z]{2} [ 0-9][0-9] [0-9:]{8}) \S+ ([^:\[ ]+)(?:\[([0-9]+)\])?: ?(.*)\z/', $line, $m) === 1) {
			return ['time' => $m[1], 'process' => $m[2], 'pid' => $m[3], 'message' => $m[4]];
		}
		if (preg_match('/\A(?:<[0-9]{1,3}>)?1 (\S+) \S+ (\S+) (\S+) \S+ (?:-|\[.*?\]) ?(.*)\z/', $line, $m) === 1) {
			return ['time' => $m[1], 'process' => $m[2], 'pid' => $m[3] === '-' ? '' : $m[3], 'message' => $m[4]];
		}
		return ['time' => '', 'process' => '', 'pid' => '', 'message' => $line];
	}

	/** Control and non-ASCII-control bytes never reach a browser table: names written by clients are untrusted. */
	public static function clean(string $line): string {
		return (string)preg_replace('/[\x00-\x08\x0b-\x1f\x7f]/', '', rtrim($line, "\r\n"));
	}

	/** Severity guessed from the message text, as the pinned page coloured its rows: `error`, `warn` or an empty string. */
	public static function severity(string $message): string {
		if (preg_match('/\b(errors?|fail(s|ed|ure)?|fatal|panic|crit(ical)?|denied|refused|unable|cannot|crash(ed)?|emerg(ency)?|alert)\b/i', $message) === 1) return 'error';
		if (preg_match('/\b(warn(ing)?s?|deprecated|time[sd]? ?out|retry(ing)?|degraded|lost|down)\b/i', $message) === 1) return 'warn';
		return '';
	}
}
