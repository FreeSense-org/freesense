<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\RestApi;

/**
 * The REST API request log: one tab-separated line per request (time, client, method, path, status, milliseconds), written
 * according to the saved level. Never a request body, a query value or a credential. Writing is best effort and never
 * changes the response. The oldest entries go when the file passes the size limit or the age limit.
 */
final readonly class RestApiRequestLog {
	public const string DEFAULT_PATH = '/var/db/freesense/rest-api-requests.log';

	public function __construct(private string $path = self::DEFAULT_PATH) {}

	/** Whether a request with this method and status is recorded at the level (off, failures, changes, all). */
	public static function records(string $level, string $method, int $status): bool {
		return match ($level) {
			'all' => true,
			'changes' => $status >= 400 || !in_array($method, ['GET', 'HEAD', 'OPTIONS'], true),
			'failures' => $status >= 400,
			default => false,
		};
	}

	public static function line(int $time, string $client, string $method, string $path, int $status, int $milliseconds): string {
		$clean = static fn(string $text, int $limit): string => substr(preg_replace('/[^\x21-\x7e]/', '?', $text) ?? '', 0, $limit);
		return implode("\t", [gmdate('Y-m-d\TH:i:s\Z', $time), $clean($client, 45), $clean($method, 8),
			$clean((string)strstr($path . '?', '?', true), 200), $status, $milliseconds]) . "\n";
	}

	public function write(RestApiSettings $settings, int $time, string $client, string $method, string $path, int $status, int $milliseconds): void {
		if (!self::records($settings->logLevel, $method, $status)) {
			return;
		}
		$directory = dirname($this->path);
		if (!is_dir($directory) || @file_put_contents($this->path, self::line($time, $client, $method, $path, $status, $milliseconds), FILE_APPEND | LOCK_EX) === false) {
			return;
		}
		$size = @filesize($this->path);
		if ($size !== false && $size > $settings->logMegabytes * 1048576) {
			$this->prune($settings, $time);
		}
	}

	/** Drop entries older than the limit in days, then the oldest lines until the file fits in the size limit. */
	public function prune(RestApiSettings $settings, int $now): void {
		$text = @file_get_contents($this->path);
		if ($text === false) {
			return;
		}
		$cut = gmdate('Y-m-d\TH:i:s\Z', $now - $settings->logDays * 86400);
		$lines = array_values(array_filter(explode("\n", $text), static fn(string $line): bool => $line !== '' && strcmp(substr($line, 0, 20), $cut) >= 0));
		$limit = $settings->logMegabytes * 1048576;
		$total = array_sum(array_map(static fn(string $line): int => strlen($line) + 1, $lines));
		// Over the limit: trim to 90 percent so the next request does not prune again.
		$target = $total > $limit ? intdiv($limit * 9, 10) : $limit;
		while ($total > $target && $lines !== []) {
			$total -= strlen(array_shift($lines)) + 1;
		}
		@file_put_contents($this->path, $lines === [] ? '' : implode("\n", $lines) . "\n", LOCK_EX);
	}
}
