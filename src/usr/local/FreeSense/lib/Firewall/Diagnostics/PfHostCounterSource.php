<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Diagnostics;

use FreeSense\System\Native\PfFacts;
use FreeSense\System\Native\SystemInfo;
use RuntimeException;

/**
 * The per-host counter source from the kernel state table: the byte counters pf keeps on every state, read through the typed
 * PfFacts and projected by NativeStateRecord. pf counts the direction that created the state first, and the projected source is
 * that initiator, so the first counter is what the source sent.
 */
final readonly class PfHostCounterSource implements HostCounterSource {
	public const int MAX_STATES = 10000;

	public function __construct(private PfFacts $facts = new SystemInfo(), private int $maxStates = self::MAX_STATES) {}

	public function read(): array {
		$list = $this->facts->pfStates($this->maxStates);
		$states = [];
		foreach ($list['states'] as $fact) {
			try {
				$row = NativeStateRecord::fromFact($fact);
			} catch (RuntimeException) {
				continue;
			}
			$states[] = ['key' => hash('xxh3', implode("\0", [$row['interface'], $row['protocol'], $row['source'], $row['destination'],
				$row['original_source'] ?? '', $row['original_destination'] ?? ''])),
				'interface' => $row['interface'], 'source' => self::host($row['source']), 'destination' => self::host($row['destination']),
				'sent' => (int)$row['bytes_in'], 'received' => (int)$row['bytes_out']];
		}
		return ['states' => $states, 'truncated' => $list['truncated']];
	}

	/** The address of an `address`, `address:port`, `[address]:port` endpoint. */
	public static function host(string $endpoint): string {
		if (str_starts_with($endpoint, '[')) {
			return substr($endpoint, 1, (int)strpos($endpoint, ']') - 1);
		}
		return substr_count($endpoint, ':') === 1 ? (string)strstr($endpoint, ':', true) : $endpoint;
	}
}
