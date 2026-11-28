<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\FilterLog;

use Closure;
use RuntimeException;

/** Current decision rows and bounded summaries across the retained System-owned newsyslog generations. */
final readonly class FilterLog {
	private const int MAX_BYTES = 1048576;
	private const int MAX_LINES = 5000;
	private const int MAX_RESPONSE = 524288;
	private const int TIME_NS = 2000000000;

	public function __construct(private string $path = '/var/log/filter.log', private ?Closure $observe = null) {}

	public function read(FilterLogFilter $filter, bool $rawDisplay = false, array $descriptions = []): array {
		$rows = [];
		$bytes = 1024;
		$collect = static function (array $row, array $endpoints, string $line) use ($filter, $rawDisplay, $descriptions, &$rows, &$bytes): ?string {
			if (!$filter->matches($row, $endpoints)) return null;
			if (count($rows) === $filter->limit) return 'rows';
			if ($rawDisplay) $row['raw'] = FilterLogRaw::line($line,$row);
			elseif (isset($descriptions[$row['tracker']])) $row['description'] = $descriptions[$row['tracker']];
			$bytes += strlen(json_encode($row, JSON_THROW_ON_ERROR)) + 1;
			if ($bytes > self::MAX_RESPONSE) return 'response';
			$rows[] = $row;
			return null;
		};
		$deadline = hrtime(true) + self::TIME_NS;
		$current = FilterLogFile::open($this->path);
		[$raw,$start] = $current->tail(self::MAX_BYTES);
		$coverage = self::records($raw, $start, self::MAX_LINES, $deadline, $collect);
		$current->verify(true);
		$collector = $this->observe === null ? FilterLogService::observed() : ($this->observe)();
		return ['rows'=>$rows, 'shown'=>count($rows)] + $coverage + ['collector'=>$collector];
	}

	/** Count decisions directly; the list display's row and response limits do not limit the charts. */
	public function summary(array $interfaceLabels = [], int $archives = FilterLogRotation::DEFAULT_COUNT): array {
		if ($archives < 0 || $archives > FilterLogRotation::MAX_COUNT) throw new \InvalidArgumentException('Invalid firewall archive count.');
		$deadline = hrtime(true) + self::TIME_NS;
		$summary = new FilterLogSummary($interfaceLabels);
		$collect = $summary->count(...);
		$current = FilterLogFile::open($this->path);
		[$raw,$start] = $current->tail(FilterLogSummary::MAX_BYTES);
		$coverage = self::records($raw, $start, FilterLogSummary::LIMIT, $deadline, $collect);
		$remaining = FilterLogSummary::MAX_BYTES - strlen($raw);
		unset($raw);
		$opened = $absent = [];
		$used = 0;
		for ($slot = 0; $slot < $archives && !$coverage['reasons']; ++$slot) {
			if (hrtime(true) >= $deadline) { $coverage['reasons'][] = 'time'; break; }
			$entry = null;
			foreach (LogCompression::cases() as $codec) {
				$path = $this->path . '.' . $slot . $codec->extension();
				if (FilterLogFile::stat($path) === false) { $absent[] = $path; continue; }
				if ($entry !== null) throw new RuntimeException('The firewall log is rotating. Refresh to try again.');
				$entry = [$path,$codec];
			}
			if ($entry === null) continue;
			$lines = FilterLogSummary::LIMIT - $coverage['scanned'];
			if ($lines === 0) { $coverage['reasons'][] = 'records'; break; }
			[$path,$codec] = $entry;
			$archive = FilterLogFile::open($path);
			$opened[] = $archive;
			$start = 0;
			if ($codec === LogCompression::Plain) {
				[$raw,$start] = $archive->tail($remaining);
			} else {
				[$raw,$reason] = $archive->expand($remaining,$deadline,$codec);
				if ($reason !== null) { $coverage['reasons'][] = $reason; break; }
			}
			$part = self::records($raw, $start, $lines, $deadline, $collect);
			$remaining -= strlen($raw);
			unset($raw);
			++$used;
			$coverage['scanned'] += $part['scanned'];
			$coverage['malformed'] += $part['malformed'];
			$coverage['partial'] = $coverage['partial'] || $part['partial'];
			$coverage['newest'] ??= $part['newest'];
			$coverage['oldest'] = $part['oldest'] ?? $coverage['oldest'];
			$coverage['reasons'] = $part['reasons'];
		}
		foreach ($absent as $path) {
			if (FilterLogFile::stat($path) !== false) throw new RuntimeException('The firewall log rotated. Refresh to try again.');
		}
		foreach ($opened as $archive) $archive->verify(false);
		$current->verify(true);
		$coverage['truncated'] = $coverage['reasons'] !== [];
		return $summary->result() + ['coverage'=>['scope'=>'current-and-rotated', 'limit'=>FilterLogSummary::LIMIT, 'archives'=>$used] + $coverage];
	}

	private static function records(string $raw, int $start, int $maxLines, int $deadline, Closure $collect): array {
		$reasons = [];
		$newest = $oldest = null;
		$scanned = $malformed = 0;
		$length = strlen($raw);
		$end = strrpos($raw, "\n");
		$partial = $length !== 0 && $end !== $length - 1;
		while ($end !== false) {
			if ($scanned === $maxLines || hrtime(true) >= $deadline) {
				$reasons[$scanned === $maxLines ? 'records' : 'time'] = true;
				break;
			}
			$previous = $end === 0 ? false : strrpos($raw, "\n", $end - $length - 1);
			if ($previous === false && $start !== 0) {
				break;
			}
			$offset = $previous === false ? 0 : $previous + 1;
			$count = $end - $offset;
			$endpoints = null;
			$line = $count > 8192 ? '' : substr($raw,$offset,$count);
			$row = FilterLogRecord::parse($line,$endpoints);
			$end = $previous;
			++$scanned;
			if ($row === null) {
				++$malformed;
				continue;
			}
			$newest ??= $row['time'];
			$oldest = $row['time'];
			$reason = $collect($row, $endpoints, $line);
			if ($reason !== null) $reasons[$reason] = true;
		}
		if ($start !== 0) {
			$reasons['bytes'] = true;
		}
		return ['scanned'=>$scanned,'malformed'=>$malformed,'partial'=>$partial,
			'truncated'=>$reasons !== [], 'reasons'=>array_keys($reasons), 'oldest'=>$oldest,'newest'=>$newest];
	}
}
