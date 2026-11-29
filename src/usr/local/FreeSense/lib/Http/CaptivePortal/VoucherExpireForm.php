<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\CaptivePortal;

use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\CaptivePortal\Runtime\SessionManager;
use FreeSense\CaptivePortal\Service\PortalRuntime;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\SystemCommand;

/** Status > Captive Portal > Expire Vouchers: ends vouchers and the sessions that use them. */
enum VoucherExpireForm: string implements SystemCommand {
	case Expire = 'expireVouchers';

	public const string PAGE = '/status/captive-portal/expire';

	public function path(): string {
		return '/api/v1' . self::PAGE;
	}

	public function permission(): ApiPermission {
		return ApiPermission::ExpireCaptivePortalVouchers;
	}

	public function schema(?DOMDocument $document = null): array {
		return StatusForm::shaped($this->path(), StatusForm::zoneField()
			+ ['vouchers' => ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => StatusForm::CODE_BYTES, 'label' => 'Voucher codes']]);
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		return StatusForm::inZone($store, $values, $authorize, static function (PortalRuntime $runtime, DOMDocument $doc, string $zone) use ($values): array {
			StatusForm::requireVouchers($doc, $zone);
			$expired = $runtime->vouchers->expire($doc, $zone, (string)$values['vouchers']);
			foreach ($runtime->sessions->sessions($zone) as $row) {
				if (!in_array($row['username'], $expired, true)) continue;
				$runtime->sessions->disconnect($doc, $zone, $row, SessionManager::CAUSE_PREEMPTED);
				$runtime->log->session($zone, (string)$row['username'], (string)$row['mac'], (string)$row['ip'], 'FORCEFULLY TERMINATING VOUCHER SESSION');
			}
			return ['message' => count($expired) . ' voucher(s) expired.', 'expired' => $expired];
		});
	}
}
