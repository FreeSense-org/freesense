<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use FreeSense\Vpn\PppServer\PppLogs;

/** The resolver's system log (/var/log/resolver.log, see etc/syslog.d): the end of the current file, newest first. */
final readonly class ResolverLog {
	public const int DEFAULT_ROWS = 500;
	private const int TAIL = 524288;

	public function __construct(private string $file = '/var/log/resolver.log') {}

	/** @return array{rows:list<array<string,string>>,available:bool} */
	public function read(string $filter = '', int $limit = self::DEFAULT_ROWS): array {
		if (!is_file($this->file) || is_link($this->file) || ($handle = @fopen($this->file, 'rb')) === false) {
			return ['rows' => [], 'available' => false];
		}
		try {
			$size = fstat($handle)['size'];
			fseek($handle, max(0, $size - self::TAIL));
			$lines = preg_split('/\R/', (string)stream_get_contents($handle, self::TAIL), -1, PREG_SPLIT_NO_EMPTY) ?: [];
		} finally {
			fclose($handle);
		}
		if ($size > self::TAIL) {
			// The first line of a partial read starts in the middle.
			array_shift($lines);
		}
		$rows = [];
		foreach (array_reverse($lines) as $line) {
			// Client supplied names reach this log: keep plain ASCII-safe text only.
			$row = PppLogs::parse((string)preg_replace('/[^ -~]/', '?', $line));
			if ($row === null || ($filter !== '' && stripos(implode(' ', $row), $filter) === false)) {
				continue;
			}
			$rows[] = $row;
			if (count($rows) >= max(1, min($limit, 2000))) {
				break;
			}
		}
		return ['rows' => $rows, 'available' => true];
	}
}
