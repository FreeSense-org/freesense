<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Packages;

use FreeSense\Http\ManagementResponse;
use FreeSense\System\Packages\PackageManager;
use FreeSense\System\Packages\PackageRepositories;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/** The "package information" answer the Installed and Available readers share. */
final class PackageInfoReply {
	public static function for(PackageManager $manager, string $name, string $repository, PackageRepositories $repos): ManagementResponse {
		try {
			return new ManagementResponse(200, ['data' => ['name' => $name, 'text' => $manager->describe($name, $repository, $repos)]]);
		} catch (InvalidField $error) {
			return ManagementResponse::error(422, 'invalid_fields', $error->getMessage());
		} catch (RuntimeException $error) {
			return ManagementResponse::error(404, 'package_unknown', $error->getMessage());
		}
	}
}
