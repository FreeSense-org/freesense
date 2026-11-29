<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\SystemCommand;

/** Interfaces > VLANs: the commands (see DeviceCommands). */
enum VlanForm: string implements SystemCommand {
	use DeviceCommands;

	case Create = 'createVlan';
	case Edit = 'editVlan';
	case Remove = 'removeVlan';

	public const string KIND = 'vlan';
	public const string PAGE = '/interfaces/vlans';
	public const string PATH = '/api/v1' . self::PAGE;

	public function permission(): ApiPermission {
		return $this === self::Remove ? ApiPermission::ManageVlans : ApiPermission::EditVlan;
	}
}
