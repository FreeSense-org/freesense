<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\SystemCommand;

/** Interfaces > Wireless: the commands that create, edit and remove a wireless clone (see DeviceCommands). */
enum WirelessForm: string implements SystemCommand {
	use DeviceCommands;

	case Create = 'createWireless';
	case Edit = 'editWireless';
	case Remove = 'removeWireless';

	public const string KIND = 'wireless';
	public const string PAGE = '/interfaces/wireless';
	public const string PATH = '/api/v1' . self::PAGE;

	public function permission(): ApiPermission {
		return $this === self::Remove ? ApiPermission::ManageWireless : ApiPermission::EditWireless;
	}
}
