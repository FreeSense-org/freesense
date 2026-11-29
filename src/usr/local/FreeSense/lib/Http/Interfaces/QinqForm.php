<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\SystemCommand;

/** Interfaces > QinQs: the commands (see DeviceCommands). */
enum QinqForm: string implements SystemCommand {
	use DeviceCommands;

	case Create = 'createQinq';
	case Edit = 'editQinq';
	case Remove = 'removeQinq';

	public const string KIND = 'qinq';
	public const string PAGE = '/interfaces/qinqs';
	public const string PATH = '/api/v1' . self::PAGE;

	public function permission(): ApiPermission {
		return $this === self::Remove ? ApiPermission::ManageQinqs : ApiPermission::EditQinq;
	}
}
