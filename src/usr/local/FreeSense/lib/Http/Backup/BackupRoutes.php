<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Backup;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\FeatureRoutes;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\SystemCommand;

/* Routes, public files, grants and commands of the Backup pages. */
final readonly class BackupRoutes implements FeatureRoutes {
	/** Exact public paths. */
	public function paths(): array {
		return [
			'/diagnostics/configuration-history' => ManagementRoute::Shell,
			'/diagnostics/backup/import' => ManagementRoute::Shell,
			'/assets/diagnostics/configuration-import.js' => ManagementRoute::ConfigurationImportScript,
			'/assets/diagnostics/backup-file.js' => ManagementRoute::BackupFileScript,
			'/api/v1/diagnostics/configuration-history' => ManagementRoute::ConfigurationHistory,
			'/assets/diagnostics/configuration-history.js' => ManagementRoute::ConfigurationHistoryScript,
		];
	}

	/** Anchored patterns, tried when no exact path matches. */
	public function patterns(): array {
		return [];
	}

	/** Public files: route, installed path and media type. */
	public function assets(): array {
		return [
			[ManagementRoute::ConfigurationHistoryScript, 'www/assets/diagnostics/configuration-history.js', 'text/javascript'],
			[ManagementRoute::ConfigurationImportScript, 'www/assets/diagnostics/configuration-import.js', 'text/javascript'],
			[ManagementRoute::BackupFileScript, 'www/assets/diagnostics/backup-file.js', 'text/javascript'],
		];
	}

	/** The grant of each route of this feature, `null` for none: [grant, route, route...]. */
	public function grants(): array {
		return [
			[ApiPermission::ConfigurationHistory, ManagementRoute::ConfigurationHistory],
			[null, ManagementRoute::ConfigurationHistoryScript, ManagementRoute::ConfigurationImportScript, ManagementRoute::BackupFileScript],
		];
	}

	/** @return array<string,SystemCommand> */
	public function commands(): array {
		$commands = [];
		foreach ([...BackupForm::cases(), ...RemoteBackupForm::cases()] as $form) $commands[$form->value] = $form;
		return $commands + [
			'restoreNetworkConfiguration' => new RestoreConfigurationForm(),
			'deleteConfigurationBackup' => new DeleteConfigurationBackupForm(),
			'saveConfigurationBackupRetention' => new ConfigurationBackupRetentionForm(),
			ImportConfigurationForm::Check->value => ImportConfigurationForm::Check,
			ImportConfigurationForm::Apply->value => ImportConfigurationForm::Apply,
		];
	}
}
