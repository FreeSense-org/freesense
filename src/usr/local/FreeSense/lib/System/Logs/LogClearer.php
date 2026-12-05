<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Logs;

use RuntimeException;

/**
 * Clear log and Reset log files of the pinned pages: the log file is emptied in place (syslogd keeps its descriptor and appends)
 * and its rotated generations are removed. Only catalogue files are touched, never a link.
 */
final readonly class LogClearer {
	/** @return bool whether the log file existed */
	public function clear(LogDefinition $log): bool {
		if (!$log->clearable) throw new RuntimeException('This log cannot be cleared.');
		$exists = false;
		clearstatcache(true, $log->file);
		if (file_exists($log->file) || is_link($log->file)) {
			if (is_link($log->file) || !is_file($log->file)) throw new RuntimeException('The log file is not a plain file.');
			$handle = @fopen($log->file, 'cb');
			if ($handle === false || !ftruncate($handle, 0)) throw new RuntimeException('The log file could not be cleared.');
			fclose($handle);
			$exists = true;
		}
		// Rotated generations: name.0, name.1.bz2 ... never a pattern that could name another log.
		foreach (glob(addcslashes($log->file, '[]*?' . chr(92)) . '.[0-9]*') ?: [] as $old) {
			if (preg_match('/\.[0-9]+(?:\.(?:bz2|gz|xz|zst))?\z/', $old) === 1 && is_file($old) && !is_link($old)) @unlink($old);
		}
		return $exists;
	}

	/** @return int the number of logs that existed, the private firewall log included (the pinned Reset log files cleared filter.log too) */
	public function clearAll(LogCatalog $catalog): int {
		$count = $this->clear($catalog->firewall) ? 1 : 0;
		foreach ($catalog->all() as $log) {
			if ($log->clearable && $this->clear($log)) ++$count;
		}
		return $count;
	}
}
