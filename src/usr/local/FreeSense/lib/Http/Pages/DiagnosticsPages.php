<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Pages;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\System\CrashReporterForm;
use FreeSense\Http\System\CrashReporterPage;
use FreeSense\Http\PageDefinition;

/* Core pages of the Diagnostics menu area. Add a page by appending one PageDefinition; CorePages concatenates the registries. */
final class DiagnosticsPages {
	/** @return list<PageDefinition> */
	public static function definitions(): array {
		return [
			new PageDefinition('diagnostics-limiter-info', \FreeSense\Http\Firewall\LimiterInfoPage::PAGE, 'Limiter Info', 'Diagnostics', null,
				ApiPermission::LimiterInfo, null, '/assets/diagnostics/limiter-info.js', null, \FreeSense\Http\Firewall\LimiterInfoPage::class),
			new PageDefinition('diagnostics-reboot', \FreeSense\Http\Diagnostics\PowerForm::REBOOT_PAGE, 'Reboot', 'Diagnostics', null,
				ApiPermission::RebootPage, null, '/assets/diagnostics/reboot.js', null, \FreeSense\Http\Diagnostics\PowerPage::class),
			new PageDefinition('diagnostics-halt', \FreeSense\Http\Diagnostics\PowerForm::HALT_PAGE, 'Halt System', 'Diagnostics', null,
				ApiPermission::HaltPage, null, '/assets/diagnostics/halt.js', null, \FreeSense\Http\Diagnostics\PowerPage::class),
			new PageDefinition('diagnostics-factory-defaults', \FreeSense\Http\Diagnostics\FactoryDefaultsForm::PAGE, 'Factory Defaults', 'Diagnostics', null,
				ApiPermission::FactoryDefaultsPage, null, '/assets/diagnostics/factory-defaults.js', \FreeSense\Http\Diagnostics\FactoryDefaultsForm::class,
				\FreeSense\Http\Diagnostics\PowerPage::class),
			new PageDefinition('diagnostics-backup', \FreeSense\Http\Backup\BackupForm::PAGE, 'Backup & Restore', 'Diagnostics', null,
				ApiPermission::Backup, null, '/assets/diagnostics/backup.js',
				\FreeSense\Http\Backup\BackupForm::class, \FreeSense\Http\Backup\BackupPage::class, tabGroup: 'diagnostics-backup'),
			new PageDefinition('diagnostics-backup-remote', \FreeSense\Http\Backup\RemoteBackupForm::PAGE, 'Remote Backup', 'Diagnostics', 'Backup & Restore',
				ApiPermission::RemoteBackup, null, '/assets/diagnostics/backup-remote.js',
				\FreeSense\Http\Backup\RemoteBackupForm::class, \FreeSense\Http\Backup\RemoteBackupPage::class, tabGroup: 'diagnostics-backup'),
			new PageDefinition('diagnostics-crash-reporter', CrashReporterForm::PAGE, 'Crash Reporter', 'Diagnostics', null,
				ApiPermission::CrashReporter, null, '/assets/diagnostics/crash-reporter.js',
				CrashReporterForm::class, CrashReporterPage::class, ['/file/{id}']),
			new PageDefinition('diagnostics-packet-capture', \FreeSense\Http\Diagnostics\PacketCaptureForm::PAGE, 'Packet Capture', 'Diagnostics', null,
				ApiPermission::PacketCapture, null, '/assets/diagnostics/packet-capture.js',
				\FreeSense\Http\Diagnostics\PacketCaptureForm::class, \FreeSense\Http\Diagnostics\PacketCapturePage::class, ['/download', '/output'],
				queryFields: ['filename' => 'text:128', 'viewdetail' => 'enum:normal|medium|high|full',
					'viewtype' => 'enum:default|aodv|carp|cnfp|lmp|pgm|pgm_zmtp1|resp|radius|rpc|rtp|rtcp|snmp|tftp|vat|wb|zmtp1|vxlan',
					'lookup' => 'enum:0|1']),
		];
	}
}
