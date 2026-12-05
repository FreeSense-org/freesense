<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Logs;

use Closure;
use FreeSense\System\CommandOutput;

/**
 * Reads the end of one catalogue log. Bounded in bytes and entries, newest entries are found first. Never follows a link, never
 * opens a file the catalogue does not name.
 */
final readonly class LogReader {
	public const int MAX_ENTRIES = 2000;
	public const int TAIL_BYTES = 4194304;

	/** @param ?Closure():?string $logins JSON of `last --libxo=json`, null when it cannot run (injected by tests) */
	public function __construct(private ?Closure $logins = null) {}

	/**
	 * @param bool $newestFirst order of the returned entries
	 * @param bool $raw the raw view: lines as written
	 * @return array{exists:bool,raw:bool,newestFirst:bool,count:int,limit:int,rows:list<array<string,string>>,lines:list<string>}
	 */
	public function read(LogDefinition $log, int $limit, bool $newestFirst, bool $raw, LogFilter $filter): array {
		$limit = max(1, min($limit, self::MAX_ENTRIES));
		$raw = $raw || $log->rawOnly;
		$base = ['exists' => true, 'raw' => $raw && $log->kind !== LogDefinition::LOGINS, 'newestFirst' => $newestFirst, 'limit' => $limit,
			'count' => 0, 'rows' => [], 'lines' => []];
		if ($log->kind === LogDefinition::LOGINS) {
			$rows = $this->logins($limit, $filter, $newestFirst);
			return ['count' => count($rows), 'rows' => $rows] + $base;
		}
		$lines = $this->tail($log->file);
		if ($lines === null) return ['exists' => false] + $base;
		// Newest first from here on; the order requested is applied to the selected window at the end.
		$selected = [];
		foreach (array_reverse($lines) as $line) {
			$line = SyslogLine::clean($line);
			if ($log->hidePpp && $raw && stripos($line, ' ppp') !== false && preg_match('/\sppp(?:\[[0-9]+\])?:/i', $line) === 1) continue;
			if ($raw) {
				if (!$filter->matchesLine($line)) continue;
				$selected[] = $line;
			} else {
				$entry = SyslogLine::parse($line);
				if (!$filter->matchesEntry($entry)) continue;
				$selected[] = $entry + ['level' => SyslogLine::severity($entry['message'])];
			}
			if (count($selected) >= $limit) break;
		}
		if (!$newestFirst) $selected = array_reverse($selected);
		return $raw ? ['count' => count($selected), 'lines' => $selected] + $base : ['count' => count($selected), 'rows' => $selected] + $base;
	}

	/** @return list<string>|null the lines at the end of the file, null when it does not exist or is not a plain readable file */
	private function tail(string $path): ?array {
		clearstatcache(true, $path);
		if (!is_file($path) || is_link($path) || ($handle = @fopen($path, 'rb')) === false) return null;
		try {
			$size = (int)(fstat($handle)['size'] ?? 0);
			if ($size > self::TAIL_BYTES) fseek($handle, $size - self::TAIL_BYTES);
			$text = (string)stream_get_contents($handle, self::TAIL_BYTES);
		} finally {
			fclose($handle);
		}
		$lines = preg_split('/\R/', $text, -1, PREG_SPLIT_NO_EMPTY) ?: [];
		// A window that starts inside a line cannot be trusted for its first line.
		if ($size > self::TAIL_BYTES) array_shift($lines);
		return $lines;
	}

	/** @return list<array{login:string,duration:string,tty:string,user:string,host:string}> the sessions `last(1)` lists, newest first */
	private function logins(int $limit, LogFilter $filter, bool $newestFirst): array {
		$json = $this->logins !== null ? ($this->logins)() : self::last();
		$data = $json === null ? null : json_decode($json, true);
		$sessions = is_array($data) ? ($data['last-information']['last'] ?? []) : [];
		$rows = [];
		foreach (is_array($sessions) ? $sessions : [] as $session) {
			if (!is_array($session)) continue;
			$login = (string)($session['login-time'] ?? '');
			if (isset($session['logout-time']) && $session['logout-time'] !== '') $login .= ' - ' . $session['logout-time'];
			$row = ['login' => SyslogLine::clean($login), 'duration' => SyslogLine::clean((string)($session['session-length'] ?? '')),
				'tty' => SyslogLine::clean((string)($session['tty'] ?? '')), 'user' => SyslogLine::clean((string)($session['user'] ?? '')),
				'host' => SyslogLine::clean((string)($session['from'] ?? ''))];
			// The pinned view filtered these on time, process (duration), pid (tty) and message (user).
			if (!$filter->matchesEntry(['time' => $row['login'], 'process' => $row['duration'], 'pid' => $row['tty'], 'message' => $row['user']])) continue;
			$rows[] = $row;
			if (count($rows) >= $limit) break;
		}
		return $newestFirst ? $rows : array_reverse($rows);
	}

	private static function last(): ?string {
		try {
			$output = CommandOutput::read(['/usr/bin/last', '--libxo=json'], 4194304);
		} catch (\RuntimeException) {
			return null;
		}
		return $output->exitCode === 0 ? $output->stdout : null;
	}
}
