<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\SystemCommand;

/** Interfaces > LAGGs: the commands (see DeviceCommands). */
enum LaggForm: string implements SystemCommand {
	use DeviceCommands;

	case Create = 'createLagg';
	case Edit = 'editLagg';
	case Remove = 'removeLagg';

	public const string KIND = 'lagg';
	public const string PAGE = '/interfaces/laggs';
	public const string PATH = '/api/v1' . self::PAGE;

	public function permission(): ApiPermission {
		return $this === self::Remove ? ApiPermission::ManageLaggs : ApiPermission::EditLagg;
	}
}
