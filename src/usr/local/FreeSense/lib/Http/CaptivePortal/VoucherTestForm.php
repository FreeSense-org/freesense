<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\CaptivePortal;

use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\CaptivePortal\Service\PortalRuntime;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\SystemCommand;

/** Status > Captive Portal > Test Vouchers: checks codes without using them. */
enum VoucherTestForm: string implements SystemCommand {
	case Test = 'testVouchers';

	public const string PAGE = '/status/captive-portal/test';

	public function path(): string {
		return '/api/v1' . self::PAGE;
	}

	public function permission(): ApiPermission {
		return ApiPermission::TestCaptivePortalVouchers;
	}

	public function schema(?DOMDocument $document = null): array {
		return StatusForm::shaped($this->path(), StatusForm::zoneField()
			+ ['vouchers' => ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => StatusForm::CODE_BYTES, 'label' => 'Voucher codes']]);
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		return StatusForm::inZone($store, $values, $authorize, static function (PortalRuntime $runtime, DOMDocument $doc, string $zone) use ($values): array {
			StatusForm::requireVouchers($doc, $zone);
			$result = $runtime->vouchers->redeem($doc, $zone, (string)$values['vouchers'], ($runtime->now)(), true);
			return ['message' => 'Voucher test finished.', 'lines' => $result['lines'], 'granted' => $result['minutes'] > 0];
		});
	}
}
