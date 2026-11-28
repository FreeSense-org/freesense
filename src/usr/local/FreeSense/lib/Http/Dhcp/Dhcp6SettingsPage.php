<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dhcp;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dhcp\Dhcp6GlobalSettings;
use FreeSense\Dhcp\Dhcp6Interfaces;

/* Read operation of Services > DHCPv6 Server > Settings. */
final readonly class Dhcp6SettingsPage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$tabs = array_values(array_map(static fn(array $row): array => ['interface' => $row['role'], 'label' => $row['label']], Dhcp6Interfaces::offered($document)));
		return new ManagementResponse(200, ['data' => Dhcp6GlobalSettings::read($document) + ['interfaces' => $tabs]]);
	}
}
