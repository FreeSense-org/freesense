<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use FreeSense\Http\ManagementResponse;
use FreeSense\System\ActivityFilter;
use FreeSense\System\ProcessActivity;

final class SystemActivityView {
	public const string PAGE = '/diagnostics/system-activity';
	public const string PATH = '/api/v1/diagnostics/system-activity';

	public static function descriptor(): array {
		return ['path' => self::PATH, 'encoding' => 'json', 'fields' => ActivityFilter::schema(), 'interfaces' => (object)[], 'checks' => [],
			'rowLimits' => ['presets' => ActivityFilter::PRESETS, 'allLimit' => ActivityFilter::ALL_ROWS_LIMIT]];
	}

	public static function snapshot(string $uri, ProcessActivity $activity): ManagementResponse {
		return DiagnosticSnapshot::read($uri, ActivityFilter::schema(), ActivityFilter::fromInput(...), $activity->read(...),
			'activity_unavailable', 'The system activity could not be read within the diagnostic limit.');
	}
}
