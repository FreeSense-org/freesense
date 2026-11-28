<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Diagnostics;

use FreeSense\Firewall\Activation\Pfctl;
use FreeSense\Network\IpLiteral;
use FreeSense\System\Native\PfFacts;
use FreeSense\System\Native\SystemInfo;

/** Source tracking entries from the kernel's source nodes, as `pfctl -s Sources` lists them: `192.0.2.2 -> 198.51.100.1 ( states 10, connections 0, rate 0.0/0s )`. */
final readonly class SourceTracking {
	public const int MAX_LINES = 20000;

	public function __construct(private Pfctl $pfctl = new Pfctl(), private PfFacts $facts = new SystemInfo()) {}

	/**
	 * @param list<array<string,mixed>> $nodes the pf-sources facts
	 * @return array{entries:list<array>,unparsed:int}
	 */
	public static function entries(array $nodes): array {
		$entries = [];
		$unparsed = 0;
		foreach ($nodes as $number => $node) {
			if ($number >= self::MAX_LINES) {
				++$unparsed;
				break;
			}
			$source = $node['source'] ?? null;
			$destination = $node['destination'] ?? null;
			$rate = $node['rate'] ?? null;
			if (!is_string($source) || !is_string($destination) || !is_array($rate) || !is_int($node['states'] ?? null) || !is_int($node['connections'] ?? null)
				|| !is_int($rate['count'] ?? null) || !is_int($rate['seconds'] ?? null)) {
				++$unparsed;
				continue;
			}
			$from = IpLiteral::parse($source);
			$to = IpLiteral::parse($destination);
			$entries[] = ['source' => $source, 'destination' => $destination, 'states' => $node['states'], 'connections' => $node['connections'],
				'rate' => sprintf('%.1f/%ds', $rate['count'] / 1000, $rate['seconds']),
				'removable' => $from !== null && $to !== null && $from->prefix === null && $to->prefix === null];
		}
		return ['entries' => $entries, 'unparsed' => $unparsed];
	}

	public function read(SourceTrackingFilter $filter, bool $sticky): array {
		$parsed = self::entries($this->facts->pfSources());
		$matching = array_values(array_filter($parsed['entries'], static fn(array $entry): bool => $filter->search === ''
			|| str_contains(strtolower($entry['source'] . ' ' . $entry['destination']), $filter->search)));
		$rows = array_slice($matching, 0, $filter->limit);
		return ['rows' => $rows, 'sticky' => $sticky, 'total' => count($parsed['entries']), 'matched' => count($matching),
			'states' => array_sum(array_column($matching, 'states')), 'unparsed' => $parsed['unparsed'], 'truncated' => count($matching) > count($rows)];
	}

	public function remove(string $source, string $destination): void {
		$this->pfctl->removeSourceTracking($source, $destination);
	}
}
