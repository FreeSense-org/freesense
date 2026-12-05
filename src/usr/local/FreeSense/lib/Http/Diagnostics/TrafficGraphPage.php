<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Diagnostics\HostRates;
use FreeSense\Firewall\Diagnostics\HostTraffic;
use FreeSense\Firewall\Diagnostics\PfHostCounterSource;
use FreeSense\Firewall\Diagnostics\StateFilter;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use FreeSense\System\PrivateServiceState;
use RuntimeException;

/**
 * Status > Traffic Graph, the per-host bandwidth of the pinned bandwidth_by_ip.php: the busiest hosts of one interface or of all,
 * local hosts or every host, ordered by what they received or what they sent. The rates are those of HostTraffic. `totals` add up the
 * listed hosts (what the local hosts received and sent; with every host a flow counts at both ends); the browser draws the live
 * graph of them from the successive replies.
 */
final readonly class TrafficGraphPage implements PageReader {
	public const string PAGE = '/status/traffic-graph';
	public const string STATE_DIRECTORY = '/var/db/freesense-traffic';
	public const int DEFAULT_COUNT = 10;
	public const int MAX_COUNT = HostRates::MAX_HOSTS;
	public const array QUERY = ['interface' => 'text:15', 'filter' => 'enum:local|all', 'sort' => 'enum:in|out', 'count' => 'int:1:' . self::MAX_COUNT];

	public function __construct(private ?HostTraffic $traffic = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$roles = StateFilter::interfaces($document);
		$role = $query['interface'] ?? 'all';
		if ($role !== 'all' && !isset($roles[$role])) {
			return ManagementResponse::error(422, 'invalid_interface', 'Choose one of the assigned interfaces.');
		}
		$filter = $query['filter'] ?? 'local';
		$sort = $query['sort'] ?? 'in';
		$count = (int)($query['count'] ?? self::DEFAULT_COUNT);
		try {
			$sample = $this->traffic()->read();
		} catch (RuntimeException) {
			return ManagementResponse::error(503, 'traffic_unavailable', 'The host traffic could not be read. Refresh to try again.');
		}
		$device = $role === 'all' ? '' : $roles[$role];
		$view = $sample['views'][$device][$filter] ?? null;
		$hosts = $view[$sort] ?? ($role === 'all' ? $sample['all'] : ($sample['devices'][$device] ?? []));
		$rows = [];
		foreach ($hosts as $host) {
			$local = HostRates::isLocal($host['address']);
			if ($filter === 'all' || $local) {
				$rows[] = $host + ['local' => $local];
			}
		}
		usort($rows, static fn(array $a, array $b): int => [$b[$sort], $a['address']] <=> [$a[$sort], $b['address']]);
		return new ManagementResponse(200, ['data' => ['interfaces' => (object)$roles, 'time' => $sample['at'], 'elapsed' => $sample['elapsed'],
			'warming' => $sample['warming'], 'truncated' => $sample['truncated'], 'matched' => $view['matched'] ?? count($rows),
			'totals' => $view['totals'] ?? ['in' => array_sum(array_column($rows, 'in')), 'out' => array_sum(array_column($rows, 'out'))],
			'hosts' => array_slice($rows, 0, $count)]]);
	}

	private function traffic(): HostTraffic {
		return $this->traffic ?? new HostTraffic(new PfHostCounterSource(),
			new PrivateServiceState(getenv('FREESENSE_TRAFFIC_DIR') ?: self::STATE_DIRECTORY));
	}
}
