<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\CaptivePortal;

use DOMDocument;
use FreeSense\CaptivePortal\PortalConfig;
use FreeSense\CaptivePortal\PortalRecords;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;

/* The MACs, Allowed IP Addresses and Allowed Hostnames tabs. */
final readonly class RecordsPage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$zone = $query['zone'] ?? '';
		if (!isset(PortalConfig::zones($document)[$zone])) {
			return ManagementResponse::error(404, 'not_found', 'Choose a captive portal zone.');
		}
		$records = match ($path) {
			'/api/v1' . AllowedIpForm::PAGE => PortalRecords::Ip,
			'/api/v1' . AllowedHostnameForm::PAGE => PortalRecords::Hostname,
			default => PortalRecords::Mac,
		};
		return new ManagementResponse(200, ['data' => ['zone' => $zone, 'descr' => PortalConfig::text(PortalConfig::zone($document, $zone), 'descr'),
			'revision' => PortalConfig::revision($document, $zone), 'rows' => $records->all($document, $zone)]]);
	}
}
