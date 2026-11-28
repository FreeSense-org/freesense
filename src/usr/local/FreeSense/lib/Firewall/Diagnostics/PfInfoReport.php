<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Diagnostics;

use Closure;
use FreeSense\System\Native\PfFacts;
use FreeSense\System\Native\SystemInfo;

/** Read the pf statistics a view needs and project them to bounded rows. The clock returns the Unix time for the uptime and rates. */
final readonly class PfInfoReport {
	public function __construct(private PfFacts $facts = new SystemInfo(), private ?Closure $clock = null) {}

	public function read(PfInfoFilter $filter): array {
		$info = PfInfo::fromStatus($this->facts->pfStatus(), $this->clock === null ? time() : ($this->clock)());
		$limits = PfInfo::limits($this->facts->pfLimits());
		$facts = $info['facts'];
		$result = ['view' => $filter->view, 'summary' => PfInfo::summary($facts, $info['counters'], $limits)];
		unset($facts['Status']);
		$result['facts'] = array_map(null, array_keys($facts), array_values($facts));
		$result['sections'] = array_values(array_unique(array_column($info['counters'], 'section')));
		$rows = [];
		switch ($filter->view) {
			case 'counters':
				$rows = array_values(array_filter($info['counters'], $filter->matchesCounter(...)));
				break;
			case 'interfaces':
				foreach (PfInfo::interfaces($this->facts->pfInterfaces()) as $name => $details) {
					if (!$filter->matchesInterface($name)) continue;
					foreach (['4', '6'] as $family) {
						if ($filter->family !== 'all' && $filter->family !== 'ipv' . $family) continue;
						$rows[] = ['name' => $name, 'family' => $family, 'references' => $details['references'],
							'inpass' => $details['stats'][$family]['inpass'] ?? null, 'inblock' => $details['stats'][$family]['inblock'] ?? null,
							'outpass' => $details['stats'][$family]['outpass'] ?? null, 'outblock' => $details['stats'][$family]['outblock'] ?? null];
					}
				}
				break;
			default:
				$timeouts = PfInfo::timeouts($this->facts->pfTimeouts());
				$result['limits'] = array_map(static fn(string $name, string $value): array => ['name' => $name, 'value' => $value],
					array_keys($limits), array_values($limits));
				$result['timeouts'] = array_map(static fn(string $name, string $value): array => ['name' => $name, 'value' => $value],
					array_keys($timeouts), array_values($timeouts));
		}
		return $result + ['rows' => array_slice($rows, 0, $filter->limit), 'matched' => count($rows), 'truncated' => count($rows) > $filter->limit];
	}
}
