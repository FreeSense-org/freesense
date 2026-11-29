<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\SystemCommand;

/** Interfaces > Bridges: the commands (see DeviceCommands). */
enum BridgeForm: string implements SystemCommand {
	use DeviceCommands;

	case Create = 'createBridge';
	case Edit = 'editBridge';
	case Remove = 'removeBridge';

	public const string KIND = 'bridge';
	public const string PAGE = '/interfaces/bridges';
	public const string PATH = '/api/v1' . self::PAGE;

	public function permission(): ApiPermission {
		return $this === self::Remove ? ApiPermission::ManageBridges : ApiPermission::EditBridge;
	}
}
