<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\CaptivePortal;

use FreeSense\CaptivePortal\PortalRecords;
use FreeSense\Http\SystemCommand;

/** Services > Captive Portal > Allowed Hostnames. */
enum AllowedHostnameForm: string implements SystemCommand {
	use RecordCommand;

	case Create = 'createCaptivePortalAllowedHostname';
	case Edit = 'editCaptivePortalAllowedHostname';
	case Remove = 'removeCaptivePortalAllowedHostname';

	public const string PAGE = '/services/captive-portal/allowed-hostnames';

	public function records(): PortalRecords {
		return PortalRecords::Hostname;
	}
}
