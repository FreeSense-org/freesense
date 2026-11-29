<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\CaptivePortal;

use FreeSense\CaptivePortal\PortalRecords;
use FreeSense\Http\SystemCommand;

/** Services > Captive Portal > MACs. */
enum MacForm: string implements SystemCommand {
	use RecordCommand;

	case Create = 'createCaptivePortalMac';
	case Edit = 'editCaptivePortalMac';
	case Remove = 'removeCaptivePortalMac';

	public const string PAGE = '/services/captive-portal/macs';

	public function records(): PortalRecords {
		return PortalRecords::Mac;
	}
}
