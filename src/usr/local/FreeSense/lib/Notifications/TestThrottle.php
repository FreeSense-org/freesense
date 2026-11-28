<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications;

use Closure;

/** Allows one test send per interval across all channels, so the page cannot be used to flood a mail server or an endpoint. */
final readonly class TestThrottle {
	public const int SECONDS = 10;

	/** @param Closure():int $clock */
	public function __construct(private string $directory, private Closure $clock) {}

	/** @return bool true when a test may start now; the moment is recorded */
	public function claim(): bool {
		if (!is_dir($this->directory) && !@mkdir($this->directory, 0700, true) && !is_dir($this->directory)) {
			return true;
		}
		$handle = fopen($this->directory . '/test.stamp', 'c+');
		if ($handle === false || !flock($handle, LOCK_EX)) {
			return true;
		}
		try {
			$now = ($this->clock)();
			$previous = (int)stream_get_contents($handle);
			if ($previous > 0 && $now >= $previous && $now - $previous < self::SECONDS) {
				return false;
			}
			ftruncate($handle, 0);
			rewind($handle);
			fwrite($handle, (string)$now);
			return true;
		} finally {
			flock($handle, LOCK_UN);
			fclose($handle);
		}
	}
}
