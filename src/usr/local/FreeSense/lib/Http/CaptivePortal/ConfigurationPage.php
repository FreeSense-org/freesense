<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\CaptivePortal;

use DOMDocument;
use FreeSense\CaptivePortal\PortalConfig;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;

/* The Configuration tab, and the stored custom pages for View and Download. */
final readonly class ConfigurationPage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$zone = $query['zone'] ?? '';
		if (!isset(PortalConfig::zones($document)[$zone])) {
			return ManagementResponse::error(404, 'not_found', 'Choose a captive portal zone.');
		}
		return str_starts_with($path, ConfigurationForm::PATH . '/page/') ? ConfigurationForm::page($document, $zone, basename($path))
			: ConfigurationForm::listing($document, $zone);
	}
}
