<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Packages;

use FreeSense\Http\FeatureRoutes;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\SystemCommand;

/* Routes, public files, grants and commands of the Packages pages. */
final readonly class PackagesRoutes implements FeatureRoutes {
	/** Exact public paths. */
	public function paths(): array {
		return [
			'/packages' => ManagementRoute::Shell,
			'/api/v1/packages' => ManagementRoute::Packages,
			'/assets/system/packages-common.js' => ManagementRoute::PackagesScript,
		];
	}

	/** Anchored patterns, tried when no exact path matches. */
	public function patterns(): array {
		return [
			'~\A/api/v1/packages/[a-z][a-z0-9-]{0,47}\z~' => ManagementRoute::PackageDetail,
			'~\A/packages/[a-z][a-z0-9-]{0,47}\z~' => ManagementRoute::Shell,
		];
	}

	/** Public files: route, installed path and media type. */
	public function assets(): array {
		return [
			[ManagementRoute::PackagesScript, 'www/assets/system/packages-common.js', 'text/javascript'],
		];
	}

	/** The grant of each route of this feature, `null` for none: [grant, route, route...]. */
	public function grants(): array {
		return [
			[null, ManagementRoute::PackagesScript, ManagementRoute::Packages, ManagementRoute::PackageDetail],
		];
	}

	/** @return array<string,SystemCommand> */
	public function commands(): array {
		$commands = [];
		foreach ([...PackageRepositoryForm::cases(), ...PackageInstallForm::cases()] as $form) {
			$commands[$form->value] = $form;
		}
		return $commands;
	}
}
