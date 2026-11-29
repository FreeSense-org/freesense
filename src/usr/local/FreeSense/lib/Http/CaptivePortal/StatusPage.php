<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\CaptivePortal;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;

/* Status > Captive Portal: Active Users, Active Vouchers, Voucher Rolls, Test Vouchers and Expire Vouchers. */
final readonly class StatusPage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$zone = $query['zone'] ?? '';
		return match (substr($path, strlen(StatusForm::PATH))) {
			'/vouchers' => StatusForm::vouchers($store, $document, $zone, false),
			'/voucher-rolls' => StatusForm::vouchers($store, $document, $zone, true),
			'/test', '/expire' => StatusForm::actions($document, $zone),
			default => StatusForm::users($store, $document, $zone),
		};
	}
}
