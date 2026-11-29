<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\CaptivePortal;

use FreeSense\CaptivePortal\PortalRecords;
use FreeSense\Http\SystemCommand;

/** Services > Captive Portal > Allowed IP Addresses. */
enum AllowedIpForm: string implements SystemCommand {
	use RecordCommand;

	case Create = 'createCaptivePortalAllowedIp';
	case Edit = 'editCaptivePortalAllowedIp';
	case Remove = 'removeCaptivePortalAllowedIp';

	public const string PAGE = '/services/captive-portal/allowed-ips';

	public function records(): PortalRecords {
		return PortalRecords::Ip;
	}
}
