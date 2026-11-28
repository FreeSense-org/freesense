<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dhcp;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use DOMXPath;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dhcp\Dhcp6Service;
use FreeSense\Dhcp\Dhcp6StaticMapping;
use FreeSense\Dhcp\Lease6List;
use FreeSense\System\PrivateServiceState;
use Throwable;

/* Read operation of Status > DHCPv6 Leases: filters (q, state, type) and the page are kept in the URL. */
final readonly class Dhcp6LeasesPage implements PageReader {
	public const array QUERY = ['q' => 'text:64', 'state' => 'enum:all|active|expired|declined|reclaimed|released', 'type' => 'enum:all|na|pd',
		'page' => 'int:1:100000'];

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$reserved = [];
		foreach ((new DOMXPath($document))->query('/freesense/dhcpdv6/*/staticmap/duid') as $node) {
			$duid = Dhcp6StaticMapping::duid($node->textContent);
			if ($duid !== null) {
				$reserved[] = $duid;
			}
		}
		$state = 'unavailable';
		$rows = [];
		if (PHP_OS === 'FreeBSD') {
			$directory = getenv('FREESENSE_KEA6_DIR') ?: '/var/db/freesense-kea6';
			try {
				if (PrivateServiceState::absent($directory)) {
					$state = 'stopped';
				} else {
					$service = new PrivateServiceState($directory);
					[$state, $rows] = $service->exclusive(static function () use ($service, $reserved): array {
						$kea = new Dhcp6Service($service);
						if (!$kea->running()) {
							return ['stopped', []];
						}
						$now = time();
						$subnets = $kea->subnets();
						return ['running', array_values(array_filter(array_map(static fn(array $lease): ?array => Lease6List::project($lease, $subnets, $reserved, $now), $kea->leases())))];
					});
				}
			} catch (Throwable) {
				return ManagementResponse::error(503, 'dhcp6_leases_unavailable', 'The DHCPv6 lease list is unavailable. Check the DHCPv6 service.');
			}
		}
		$page = Lease6List::page($rows, $query['q'] ?? '', $query['state'] ?? 'all', $query['type'] ?? 'all', (int)($query['page'] ?? 1));
		return new ManagementResponse(200, ['data' => ['service' => $state] + $page]);
	}
}
