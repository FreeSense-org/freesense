<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\CaptivePortal;

use DOMDocument;
use FreeSense\CaptivePortal\PortalConfig;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;

/* The Vouchers tab, and the CSV export of a roll. */
final readonly class VouchersPage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$zone = $query['zone'] ?? '';
		if (!isset(PortalConfig::zones($document)[$zone])) {
			return ManagementResponse::error(404, 'not_found', 'Choose a captive portal zone.');
		}
		return str_starts_with($path, VoucherForm::PATH . '/export/') ? VoucherForm::export($document, $zone, (int)basename($path))
			: VoucherForm::listing($document, $zone);
	}
}
