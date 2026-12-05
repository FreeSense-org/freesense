<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\InterfaceAssignments;
use FreeSense\Network\Interfaces\InterfaceSettings;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Wireless\WirelessInterfaceView;
use FreeSense\Network\Wireless\WirelessSettings;

/* Read operations of the interface pages: the list of interfaces at the page path, one interface with ?if=<role>. */
final readonly class InterfaceSettingsPage implements PageReader {
	public function __construct(private SnapshotCollector $collector = new SnapshotCollector(), private ?WirelessInterfaceView $wireless = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$devices = $this->collector->collect()->devices;
		if ($path === InterfaceSettingsForm::PATH && !isset($query['if'])) {
			$rows = (new InterfaceAssignments())->view($document, $devices, false)['assignments'];
			return new ManagementResponse(200, ['data' => ['interfaces' => array_map(static fn(array $row): array => array_diff_key($row, ['usage' => 1, 'deletable' => 1]), $rows)]]);
		}
		if ($path === InterfaceSettingsForm::PATH && preg_match('~\A' . InterfaceSettingsForm::ID_PATTERN . '\z~', $query['if']) === 1) {
			try {
				$state = (new InterfaceSettings())->read($document, $query['if'], $devices);
				$interface = $document->getElementsByTagName('interfaces')->item(0)?->getElementsByTagName($query['if'])->item(0);
				$wireless = $interface instanceof \DOMElement ? ($this->wireless ?? new WirelessInterfaceView())->read($document, $interface, WirelessSettings::deviceOf($interface)) : null;
				return new ManagementResponse(200, ['data' => $state + ($wireless === null ? [] : ['wireless' => $wireless])]);
			} catch (DomainException) {
				return ManagementResponse::error(404, 'not_found', 'No such interface.');
			}
		}
		return ManagementResponse::error(404, 'not_found', 'No such resource.');
	}
}
