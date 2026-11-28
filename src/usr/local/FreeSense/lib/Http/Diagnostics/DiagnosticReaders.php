<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use FreeSense\Firewall\Diagnostics\TableDiagnostic;
use FreeSense\System\ProcessActivity;
use FreeSense\System\SmartDiagnostic;

/** The native readers behind System Activity, S.M.A.R.T. Status and Tables. Tests replace them with recorded output. */
final readonly class DiagnosticReaders {
	public function __construct(public ProcessActivity $activity = new ProcessActivity(), public SmartDiagnostic $smart = new SmartDiagnostic(),
		public TableDiagnostic $tables = new TableDiagnostic()) {}
}
