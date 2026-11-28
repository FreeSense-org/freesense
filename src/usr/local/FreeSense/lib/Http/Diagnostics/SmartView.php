<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\ValidatedSnapshot;
use FreeSense\System\SmartDiagnostic;
use FreeSense\System\SmartQuery;

final class SmartView {
	public const string PAGE = '/diagnostics/smart';
	public const string PATH = '/api/v1/diagnostics/smart';

	public static function descriptor(): array {
		return ['path' => self::PATH, 'encoding' => 'json', 'fields' => SmartQuery::schema(), 'checks' => []];
	}

	public static function snapshot(string $uri, SmartDiagnostic $smart): ManagementResponse {
		return ValidatedSnapshot::read($uri, SmartQuery::schema(), SmartQuery::fromInput(...), $smart->read(...),
			'smart_unavailable', 'S.M.A.R.T. data could not be read within the diagnostic limit.');
	}
}
