<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\SystemCommand;

/** Interfaces > VXLANs: the commands (see DeviceCommands). */
enum VxlanForm: string implements SystemCommand {
	use DeviceCommands;

	case Create = 'createVxlan';
	case Edit = 'editVxlan';
	case Remove = 'removeVxlan';

	public const string KIND = 'vxlan';
	public const string PAGE = '/interfaces/vxlans';
	public const string PATH = '/api/v1' . self::PAGE;

	public function permission(): ApiPermission {
		return $this === self::Remove ? ApiPermission::ManageVxlans : ApiPermission::EditVxlan;
	}
}
