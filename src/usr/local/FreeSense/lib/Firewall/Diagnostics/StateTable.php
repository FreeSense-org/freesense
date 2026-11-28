<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Diagnostics;

use Closure;
use FreeSense\System\Native\PfFacts;
use FreeSense\System\Native\SystemInfo;
use InvalidArgumentException;

/** Read the kernel state table once through the typed PfFacts. Queries never reach the helper arguments. */
final readonly class StateTable {
	private const int MAX_RECORDS = 5000;
	private const int MAX_RESPONSE = 524288;

	public function __construct(private int $maxRecords = self::MAX_RECORDS, private int $maxResponse = self::MAX_RESPONSE, private PfFacts $facts = new SystemInfo()) {
		if ($maxRecords < 1 || $maxRecords > self::MAX_RECORDS || $maxResponse < 256 || $maxResponse > self::MAX_RESPONSE) {
			throw new InvalidArgumentException('State-table limits exceed the supported read budget.');
		}
	}

	/** With a sink, every scanned record goes to it and the result carries counts only. */
	public function read(StateFilter $filter, ?Closure $sink = null): array {
		$scan = new StateScan($filter, $this->maxResponse, $sink);
		$list = $this->facts->pfStates($this->maxRecords);
		foreach ($list['states'] as $state) {
			$scan->add($state);
		}
		return $scan->finish($list['truncated'] ? 'records' : null);
	}
}
