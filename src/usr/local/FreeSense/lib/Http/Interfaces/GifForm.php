<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\SystemCommand;

/** Interfaces > GIFs: the commands (see DeviceCommands). */
enum GifForm: string implements SystemCommand {
	use DeviceCommands;

	case Create = 'createGif';
	case Edit = 'editGif';
	case Remove = 'removeGif';

	public const string KIND = 'gif';
	public const string PAGE = '/interfaces/gifs';
	public const string PATH = '/api/v1' . self::PAGE;

	public function permission(): ApiPermission {
		return $this === self::Remove ? ApiPermission::ManageGifs : ApiPermission::EditGif;
	}
}
