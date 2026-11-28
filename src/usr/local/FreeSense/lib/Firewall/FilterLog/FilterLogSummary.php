<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\FilterLog;

/** Aggregate decision metadata from newest to oldest while the private log is open. */
final class FilterLogSummary {
	public const int LIMIT = 10000;
	public const int MAX_BYTES = 4194304;
	private const int TOP = 5;
	private array $counts = ['action'=>[], 'interface'=>[], 'protocol'=>[], 'source'=>[],
		'destination'=>[], 'sourcePort'=>[], 'destinationPort'=>[]];

	public function __construct(private readonly array $interfaceLabels = []) {}

	public function count(array $row, array $endpoints): void {
		$protocol = strtoupper($row['protocol']);
		$values = ['action'=>$row['action'], 'interface'=>$this->interfaceLabels[$row['interface']] ?? $row['interface'],
			'protocol'=>$protocol, 'source'=>$endpoints['source']->selector(), 'destination'=>$endpoints['destination']->selector(),
			'sourcePort'=>self::portLabel($protocol, $endpoints['sourcePort']), 'destinationPort'=>self::portLabel($protocol, $endpoints['destinationPort'])];
		foreach ($values as $facet=>$label) {
			$this->counts[$facet][$label] = 1 + ($this->counts[$facet][$label] ?? 0);
		}
	}

	/** Missing transport data belongs to Other. A literal port zero has its own named bucket. */
	private static function portLabel(string $protocol, ?int $port): string {
		if ($port === null) return '';
		return $port === 0 ? '0' : $protocol . '/' . $port;
	}

	public function result(): array {
		$actions = $this->counts['action'];
		$entries = array_sum($actions);
		$facets = [];
		foreach ($this->counts as $facet=>$counts) {
			$distinct = count($counts);
			unset($counts['']);
			arsort($counts, SORT_NUMERIC);
			$top = array_slice($counts, 0, self::TOP, true);
			$items = [];
			foreach ($top as $label=>$count) {
				$label = (string)$label;
				$item = ['label'=>$label, 'count'=>$count];
				if (($facet === 'sourcePort' || $facet === 'destinationPort') && str_contains($label, '/')) {
					[$protocol,$port] = explode('/', $label, 2);
					$service = getservbyport((int)$port, strtolower($protocol));
					if ($service !== false) $item['service'] = $service;
				}
				$items[] = $item;
			}
			$facets[$facet] = ['items'=>$items, 'other'=>$entries - array_sum($top), 'distinct'=>$distinct];
		}
		return ['totals'=>['entries'=>$entries, 'block'=>$actions['block'] ?? 0, 'pass'=>$actions['pass'] ?? 0,
			'sources'=>count($this->counts['source'])], 'facets'=>$facets];
	}
}
