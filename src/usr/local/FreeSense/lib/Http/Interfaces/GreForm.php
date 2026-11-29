<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\SystemCommand;

/** Interfaces > GREs: the commands (see DeviceCommands). */
enum GreForm: string implements SystemCommand {
	use DeviceCommands;

	case Create = 'createGre';
	case Edit = 'editGre';
	case Remove = 'removeGre';

	public const string KIND = 'gre';
	public const string PAGE = '/interfaces/gres';
	public const string PATH = '/api/v1' . self::PAGE;

	public function permission(): ApiPermission {
		return $this === self::Remove ? ApiPermission::ManageGres : ApiPermission::EditGre;
	}
}
