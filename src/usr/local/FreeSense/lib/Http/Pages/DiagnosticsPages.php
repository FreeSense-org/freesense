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
			new PageDefinition('diagnostics-crash-reporter', CrashReporterForm::PAGE, 'Crash Reporter', 'Diagnostics', null,
				ApiPermission::CrashReporter, null, '/assets/diagnostics/crash-reporter.js',
				CrashReporterForm::class, CrashReporterPage::class, ['/file/{id}']),
		];
	}
}
