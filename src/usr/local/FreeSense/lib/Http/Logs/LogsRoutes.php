<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Logs;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\FeatureRoutes;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\SystemCommand;

/* Routes, public files, grants and commands of the Logs pages. */
final readonly class LogsRoutes implements FeatureRoutes {
	/** Exact public paths. */
	public function paths(): array {
		return [
			FilterLogView::PAGE => ManagementRoute::Shell,
			FilterLogView::LIVE_PAGE => ManagementRoute::Shell,
			FilterLogView::SUMMARY_PAGE => ManagementRoute::Shell,
			LogDisplayForm::PAGE => ManagementRoute::Shell,
			RemoteSyslogForm::PAGE => ManagementRoute::Shell,
			'/assets/status/filter-log.js' => ManagementRoute::FilterLogScript,
			LogDisplayForm::PATH => ManagementRoute::LogDisplay,
			DefaultRuleLogForm::PATH => ManagementRoute::DefaultRuleLogging,
			LogStorageForm::PATH => ManagementRoute::LogStorage,
			LogPolicyForm::PATH => ManagementRoute::LogPolicy,
			RemoteSyslogForm::PATH => ManagementRoute::RemoteSyslog,
			RemoteSyslogActivationForm::PATH => ManagementRoute::RemoteSyslogActivation,
			'/assets/status/remote-syslog.js' => ManagementRoute::RemoteSyslogScript,
			'/assets/status/log-display.js' => ManagementRoute::LogDisplayScript,
			FilterLogView::PATH => ManagementRoute::FilterLog,
			FilterLogView::LIVE_PATH => ManagementRoute::LiveFilterLog,
			FilterLogView::SUMMARY_PATH => ManagementRoute::FilterLogSummary,
			'/assets/status/filter-log-summary.js' => ManagementRoute::FilterLogSummaryScript,
		];
	}

	/** Anchored patterns, tried when no exact path matches. */
	public function patterns(): array {
		return [];
	}

	/** Public files: route, installed path and media type. */
	public function assets(): array {
		return [
			[ManagementRoute::LogDisplayScript, 'www/assets/status/log-display.js', 'text/javascript'],
			[ManagementRoute::RemoteSyslogScript, 'www/assets/status/remote-syslog.js', 'text/javascript'],
			[ManagementRoute::FilterLogScript, 'www/assets/status/filter-log.js', 'text/javascript'],
			[ManagementRoute::FilterLogSummaryScript, 'www/assets/status/filter-log-summary.js', 'text/javascript'],
		];
	}

	/** The grant of each route of this feature, `null` for none: [grant, route, route...]. */
	public function grants(): array {
		return [
			[ApiPermission::LiveFirewallLogs, ManagementRoute::LiveFilterLog],
			[ApiPermission::FirewallLogSummary, ManagementRoute::FilterLogSummary],
			[ApiPermission::FirewallLogs, ManagementRoute::FilterLog],
			[ApiPermission::LogDisplay, ManagementRoute::LogDisplay, ManagementRoute::LogStorage, ManagementRoute::LogPolicy, ManagementRoute::DefaultRuleLogging,
				ManagementRoute::RemoteSyslog, ManagementRoute::RemoteSyslogActivation],
			[null, ManagementRoute::LogDisplayScript, ManagementRoute::RemoteSyslogScript, ManagementRoute::FilterLogScript,
				ManagementRoute::FilterLogSummaryScript],
		];
	}

	/** @return array<string,SystemCommand> */
	public function commands(): array {
		return [
			'saveLogDisplay' => new LogDisplayForm(),
			'saveLogStorage' => new LogStorageForm(),
			'saveDefaultRuleLogging' => new DefaultRuleLogForm(),
			RemoteSyslogForm::OPERATION => new RemoteSyslogForm(),
			RemoteSyslogActivationForm::OPERATION => new RemoteSyslogActivationForm(),
			LogPolicyForm::OPERATION => new LogPolicyForm(),
			LogOverridesForm::OPERATION => new LogOverridesForm(),
			ClearLogForm::Clear->value => ClearLogForm::Clear,
			ClearLogForm::Reset->value => ClearLogForm::Reset,
		];
	}
}
