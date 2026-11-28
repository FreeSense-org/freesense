<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Diagnostics;

/** Accumulate the state rows inside the record and serialized display budgets. */
final class StateScan {
	private array $rows = [], $devices = [], $reasons = [];
	private int $scanned = 0, $matched = 0, $established = 0;
	private int $responseBytes = 256;

	/** The optional sink receives every parsed record instead of the filtered, bounded row list. */
	public function __construct(private readonly StateFilter $filter, private readonly int $maxResponse,
		private readonly ?\Closure $sink = null) {}

	/** Take one state row of the kernel list, in order. */
	public function add(array $fact): void {
		$this->collect(NativeStateRecord::fromFact($fact));
	}

	private function collect(array $row): void {
		$this->scanned++;
		if ($this->sink !== null) {
			($this->sink)($row);
			return;
		}
		if (!$this->filter->accepts($row)) {
			return;
		}
		$this->matched++;
		if (count($this->rows) === $this->filter->limit) {
			$this->reasons['rows'] = true;
			return;
		}
		$bytes = strlen(json_encode($row, JSON_THROW_ON_ERROR)) + 1;
		if (isset($this->reasons['response']) || $this->responseBytes + $bytes > $this->maxResponse) {
			$this->reasons['response'] = true;
			return;
		}
		$this->responseBytes += $bytes;
		$this->rows[] = $row;
		$this->devices[$row['interface']] = true;
		if (str_contains($row['state'], 'ESTABLISHED')) {
			$this->established++;
		}
	}

	public function finish(?string $cutoff): array {
		if ($cutoff !== null) {
			$this->reasons[$cutoff] = true;
		}
		$complete = $cutoff === null && !isset($this->reasons['records']);
		return ['rows'=>$this->rows, 'scanned'=>$this->scanned, 'total'=>$complete ? $this->scanned : null,
			'matched'=>$complete ? $this->matched : null, 'shown'=>count($this->rows), 'established'=>$this->established,
			'interfaces'=>count($this->devices), 'truncated'=>$this->reasons !== [], 'reasons'=>array_keys($this->reasons)];
	}
}
