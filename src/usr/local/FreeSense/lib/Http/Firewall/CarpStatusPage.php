<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use DOMDocument;
use DOMXPath;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use FreeSense\Network\VirtualIp\CarpStatus;
use FreeSense\Network\VirtualIp\VirtualIp;
use FreeSense\Network\VirtualIp\VirtualIps;

/** Status > CARP: every CARP address with its state, the node settings and the state synchronization host IDs. */
final readonly class CarpStatusPage implements PageReader {
	public function __construct(private ?CarpStatus $carp = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$carp = $this->carp ?? new CarpStatus();
		$entries = VirtualIps::entries($document);
		$enabled = $carp->enabled();
		$path = new DOMXPath($document);
		$rows = [];
		foreach ($entries as $vip) {
			if (($vip['mode'] ?? '') !== 'carp') {
				continue;
			}
			$descr = trim($path->evaluate("string(/freesense/interfaces/{$vip['role']}/descr)"));
			$aliases = array_values(array_column(array_filter($entries,
				static fn(array $row): bool => $row['role'] === VirtualIp::PARENT . $vip['id']), 'address'));
			$rows[] = ['status' => $enabled ? ($carp->stateOf($document, VirtualIp::PARENT . $vip['id']) ?? 'INIT') : 'DISABLED',
				'interface' => $descr !== '' ? $descr : strtoupper($vip['role']), 'vhid' => $vip['vhid'],
				'address' => $vip['address'] . (isset($vip['subnet_bits']) ? '/' . $vip['subnet_bits'] : ''), 'aliases' => $aliases,
				'description' => $vip['description'] ?? ''];
		}
		return new ManagementResponse(200, ['data' => ['revision' => CarpStatusForm::revision($document), 'enabled' => $enabled,
			'maintenance' => CarpStatusForm::maintenance($document), 'demotion' => $carp->demotion(), 'vips' => $rows,
			'hostIds' => $carp->hostIds()]]);
	}
}
