<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Update;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\FeatureRoutes;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\SystemCommand;

/* Routes, public files, grants and commands of the Update pages. */
final readonly class UpdateRoutes implements FeatureRoutes {
	/** Exact public paths. */
	public function paths(): array {
		return [
			ZfsStatusView::PATH => ManagementRoute::ZfsStatus,
			ZfsStatusView::STORAGE_PATH => ManagementRoute::StorageStatus,
		];
	}

	/** Anchored patterns, tried when no exact path matches. */
	public function patterns(): array {
		return [];
	}

	/** Public files: route, installed path and media type. */
	public function assets(): array {
		return [];
	}

	/** The grant of each route of this feature, `null` for none: [grant, route, route...]. */
	public function grants(): array {
		return [
			[ApiPermission::SystemStatus, ManagementRoute::ZfsStatus, ManagementRoute::StorageStatus],
		];
	}

	/** @return array<string,SystemCommand> */
	public function commands(): array {
		$commands = [];
		foreach ([
			...UpdateSettingsForm::cases(),
			...SystemUpdateForm::cases(),
			...BootEnvironmentForm::cases(),
			...BootEnvironmentSettingsForm::cases(),
			...ZfsPoolForm::cases(),
		] as $form) {
			$commands[$form->value] = $form;
		}
		return $commands;
	}
}
