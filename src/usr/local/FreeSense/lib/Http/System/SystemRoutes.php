<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\FeatureRoutes;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\SystemCommand;

/* Routes, public files, grants and commands of the System pages. */
final readonly class SystemRoutes implements FeatureRoutes {
	/** Exact public paths. */
	public function paths(): array {
		return [
			\FreeSense\System\SystemStatus::INFO => ManagementRoute::SystemInfo,
			\FreeSense\System\SystemStatus::LIVE => ManagementRoute::SystemMetrics,
			'/assets/status/system.js' => ManagementRoute::SystemWidgetScript,
			'/assets/status/storage.js' => ManagementRoute::StorageWidgetScript,
			'/assets/status/dashboard-widgets.js' => ManagementRoute::DashboardWidgetsScript,
			NoticeView::PATH => ManagementRoute::Notices,
			NoticeView::COUNT_PATH => ManagementRoute::NoticeCount,
			'/status/services' => ManagementRoute::Shell,
			'/api/v1/status/services' => ManagementRoute::ServiceInventory,
			'/assets/status/services.js' => ManagementRoute::ServiceInventoryScript,
			'/assets/system/central-management.js' => ManagementRoute::CentralManagementScript,
		];
	}

	/** Anchored patterns, tried when no exact path matches. */
	public function patterns(): array {
		return [];
	}

	/** Public files: route, installed path and media type. */
	public function assets(): array {
		return [
			[ManagementRoute::SystemWidgetScript, 'www/assets/status/system.js','text/javascript'],
			[ManagementRoute::StorageWidgetScript, 'www/assets/status/storage.js','text/javascript'],
			[ManagementRoute::DashboardWidgetsScript, 'www/assets/status/dashboard-widgets.js','text/javascript'],
			[ManagementRoute::ServiceInventoryScript, 'www/assets/status/services.js','text/javascript'],
			[ManagementRoute::CentralManagementScript, 'www/assets/system/central-management.js','text/javascript'],
		];
	}

	/** The grant of each route of this feature, `null` for none: [grant, route, route...]. */
	public function grants(): array {
		return [
			[ApiPermission::SystemStatus, ManagementRoute::SystemInfo, ManagementRoute::SystemMetrics],
			[null, ManagementRoute::SystemWidgetScript, ManagementRoute::StorageWidgetScript, ManagementRoute::DashboardWidgetsScript, ManagementRoute::ServiceInventoryScript, ManagementRoute::CentralManagementScript],
			[ApiPermission::Notices, ManagementRoute::Notices, ManagementRoute::NoticeCount],
			[ApiPermission::ServiceInventory, ManagementRoute::ServiceInventory],
		];
	}

	/** @return array<string,SystemCommand> */
	public function commands(): array {
		$commands = [
			ServiceControlForm::OPERATION => new ServiceControlForm(),
		];
		foreach ([
			...GeneralSetupForm::cases(),
			...SetupGuideForm::cases(),
			...AdvancedNetworkForm::cases(),
			...SystemTunableForm::cases(),
			...PerformanceForm::cases(),
			...NotificationForm::cases(),
			...AdminAccessForm::cases(),
			...FleetChangeForm::cases(),
			...RestApiSettingsForm::cases(),
			...RestApiListenerForm::cases(),
			...RestApiLogForm::cases(),
			...MiscSettingsForm::cases(),
			...CrashReporterForm::cases(),
			...NoticeForm::cases(),
			...HaSyncForm::cases(),
		] as $form) {
			$commands[$form->value] = $form;
		}
		return $commands;
	}
}
