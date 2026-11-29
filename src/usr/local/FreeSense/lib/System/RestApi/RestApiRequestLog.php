<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\RestApi;

/**
 * The REST API request log, as in 1.2: one JSON object per line and per request of an API key (not of the WebUI's own browser
 * session): time, client, method, path, status, milliseconds, key ID, user, listener, whether it changes something, error code
 * and user agent. Never a request body, a query value or a key secret. Written according to the saved level; writing is best
 * effort and never changes the response. Old entries go at the age limit, the oldest ones at the size limit.
 */
final readonly class RestApiRequestLog {
	public const string DEFAULT_PATH = '/var/db/freesense/rest-api-requests.log';

	public function __construct(private string $path = self::DEFAULT_PATH) {}

	/** Whether a request with this method and status is recorded at the level (off, failures, changes, all). */
	public static function records(string $level, string $method, int $status): bool {
		return match ($level) {
			'all' => true,
			'changes' => $status >= 400 || self::writes($method),
			'failures' => $status >= 400,
			default => false,
		};
	}

	public static function writes(string $method): bool {
		return !in_array($method, ['GET', 'HEAD', 'OPTIONS'], true);
	}

	/** @param array<string,mixed> $entry t, ip, m, p, s, ms, k, u, l, c, ua */
	public static function line(array $entry): string {
		$clean = static fn(string $name, int $limit): string => substr(preg_replace('/[\x00-\x1f\x7f]/', '', (string)($entry[$name] ?? '')) ?? '', 0, $limit);
		// The path without its query: query values may be sensitive.
		$path = (string)strstr(($entry['p'] ?? '') . '?', '?', true);
		return json_encode(['t' => (int)($entry['t'] ?? 0), 'ip' => $clean('ip', 45), 'm' => $clean('m', 10),
			'p' => substr(preg_replace('/[^\x21-\x7e]/', '?', $path) ?? '', 0, 300), 's' => (int)($entry['s'] ?? 0), 'ms' => (int)($entry['ms'] ?? 0),
			'k' => $clean('k', 12), 'u' => $clean('u', 64), 'l' => $clean('l', 32), 'w' => self::writes((string)($entry['m'] ?? '')),
			'c' => $clean('c', 64), 'ua' => $clean('ua', 160)], JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE) . "\n";
	}

	/** @param array<string,mixed> $entry */
	public function write(RestApiSettings $settings, array $entry): void {
		if (!self::records($settings->logLevel, (string)($entry['m'] ?? ''), (int)($entry['s'] ?? 0))) {
			return;
		}
		if (!is_dir(dirname($this->path)) || @file_put_contents($this->path, self::line($entry), FILE_APPEND | LOCK_EX) === false) {
			return;
		}
		@chmod($this->path, 0600);
		if ($this->size() > $settings->logMegabytes * 1048576) {
			$this->prune($settings, (int)($entry['t'] ?? time()));
		}
	}

	/** Drop entries older than the limit in days, then the oldest lines until the file fits in the size limit. */
	public function prune(RestApiSettings $settings, int $now): void {
		if (!is_file($this->path)) {
			return;
		}
		$cut = $now - $settings->logDays * 86400;
		$lines = array_values(array_filter($this->lines(), static function (string $line) use ($cut): bool {
			$entry = json_decode($line, true);
			return is_array($entry) && (int)($entry['t'] ?? 0) >= $cut;
		}));
		$limit = $settings->logMegabytes * 1048576;
		$total = array_sum(array_map(static fn(string $line): int => strlen($line) + 1, $lines));
		// Over the limit: trim to 90 percent so the next request does not prune again.
		$target = $total > $limit ? intdiv($limit * 9, 10) : $limit;
		$first = 0;
		while ($total > $target && $first < count($lines)) {
			$total -= strlen($lines[$first++]) + 1;
		}
		$lines = array_slice($lines, $first);
		@file_put_contents($this->path, $lines === [] ? '' : implode("\n", $lines) . "\n", LOCK_EX);
	}

	/** Remove every entry. */
	public function clear(): bool {
		return !is_file($this->path) || @file_put_contents($this->path, '', LOCK_EX) !== false;
	}

	public function size(): int {
		clearstatcache(true, $this->path);
		return is_file($this->path) ? (int)filesize($this->path) : 0;
	}

	/** @return list<string> */
	private function lines(): array {
		$lines = is_file($this->path) ? @file($this->path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) : [];
		return is_array($lines) ? $lines : [];
	}

	/** @return list<array<string,mixed>> every readable entry, oldest first */
	public function entries(): array {
		$entries = [];
		foreach ($this->lines() as $line) {
			$entry = json_decode($line, true);
			if (is_array($entry) && is_int($entry['t'] ?? null) && is_int($entry['s'] ?? null)) {
				$entries[] = $entry;
			}
		}
		return $entries;
	}

	/**
	 * The entries that match, newest first. `since` is a time; every word of `q` must appear; `status` is '', ok, failed, 4xx, 5xx or a
	 * code; `method`; `listener` is '', gui or a listener ID; `kind` is '', read or write.
	 * @param list<array<string,mixed>> $entries
	 * @param array<string,mixed> $filter
	 * @return list<array<string,mixed>>
	 */
	public static function filter(array $entries, array $filter): array {
		$words = preg_split('/\s+/', strtolower((string)($filter['q'] ?? '')), -1, PREG_SPLIT_NO_EMPTY) ?: [];
		$status = (string)($filter['status'] ?? '');
		$method = (string)($filter['method'] ?? '');
		$listener = (string)($filter['listener'] ?? '');
		$kind = (string)($filter['kind'] ?? '');
		$matches = [];
		foreach ($entries as $entry) {
			$code = (int)$entry['s'];
			if ((int)$entry['t'] < (int)($filter['since'] ?? 0) || ($method !== '' && ($entry['m'] ?? '') !== $method)
				|| ($listener !== '' && (($entry['l'] ?? '') === '' ? 'gui' : $entry['l']) !== $listener)
				|| ($kind === 'write' && empty($entry['w'])) || ($kind === 'read' && !empty($entry['w']))
				|| ($status === 'ok' && $code >= 400) || ($status === 'failed' && $code < 400)
				|| (preg_match('/\A([1-5])xx\z/', $status, $class) === 1 && intdiv($code, 100) !== (int)$class[1])
				|| (ctype_digit($status) && $code !== (int)$status)) {
				continue;
			}
			if ($words !== []) {
				$text = strtolower(implode(' ', [$entry['m'] ?? '', $entry['p'] ?? '', $entry['k'] ?? '', $entry['u'] ?? '', $entry['ip'] ?? '',
					$entry['c'] ?? '', $code, $entry['ua'] ?? '']));
				if (array_any($words, static fn(string $word): bool => !str_contains($text, $word))) {
					continue;
				}
			}
			$matches[] = $entry;
		}
		return array_reverse($matches);
	}

	/**
	 * The last 24 hours: totals, failures, distinct clients, average duration, hourly buckets and the busiest keys, clients and
	 * failing addresses.
	 * @param list<array<string,mixed>> $entries
	 * @return array<string,mixed>
	 */
	public static function summary(array $entries, int $now, int $hours = 24): array {
		$start = (intdiv($now, 3600) - $hours + 1) * 3600;
		$buckets = [];
		for ($hour = 0; $hour < $hours; $hour++) {
			$buckets[] = ['t' => $start + $hour * 3600, 'ok' => 0, 'failed' => 0];
		}
		$total = $failed = $milliseconds = 0;
		$clients = $keys = $failing = [];
		foreach ($entries as $entry) {
			$time = (int)$entry['t'];
			if ($time < $start || $time >= $start + $hours * 3600) {
				continue;
			}
			$bad = (int)$entry['s'] >= 400;
			$buckets[intdiv($time - $start, 3600)][$bad ? 'failed' : 'ok']++;
			$total++;
			$milliseconds += (int)($entry['ms'] ?? 0);
			$address = (string)($entry['ip'] ?? '');
			$clients[$address] = ($clients[$address] ?? 0) + 1;
			if (($entry['k'] ?? '') !== '') {
				$key = $entry['k'] . "\t" . ($entry['u'] ?? '');
				$keys[$key] = ($keys[$key] ?? 0) + 1;
			}
			if ($bad) {
				$failed++;
				$failing[$address] = ($failing[$address] ?? 0) + 1;
			}
		}
		$top = static function (array $counts, array $names): array {
			arsort($counts);
			$rows = [];
			foreach (array_slice($counts, 0, 5, true) as $key => $count) {
				$rows[] = array_combine($names, [...explode("\t", (string)$key), $count]);
			}
			return $rows;
		};
		return ['total' => $total, 'failed' => $failed, 'clients' => count($clients), 'averageMs' => $total === 0 ? 0 : (int)round($milliseconds / $total),
			'buckets' => $buckets, 'topKeys' => $top($keys, ['id', 'user', 'count']), 'topClients' => $top($clients, ['address', 'count']),
			'topFailing' => $top($failing, ['address', 'count'])];
	}
}
