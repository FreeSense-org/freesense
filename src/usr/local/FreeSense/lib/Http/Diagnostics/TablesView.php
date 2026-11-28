<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\ValidatedSnapshot;
use DOMDocument;
use FreeSense\Firewall\Diagnostics\TableDiagnostic;
use FreeSense\Firewall\Diagnostics\TableFilter;

final class TablesView {
	public const string PAGE = '/diagnostics/tables';
	public const string PATH = '/api/v1/diagnostics/tables';

	public static function descriptor(): array {
		return ['path' => self::PATH, 'encoding' => 'json', 'fields' => TableFilter::schema(), 'checks' => [],
			'rowLimits' => ['presets' => TableFilter::PRESETS, 'allLimit' => TableFilter::ALL_ROWS_LIMIT]];
	}

	public static function snapshot(DOMDocument $doc, string $uri, TableDiagnostic $tables): ManagementResponse {
		$labels = TableDiagnostic::labels($doc);
		return ValidatedSnapshot::read($uri, TableFilter::schema(), TableFilter::fromInput(...),
			static fn(TableFilter $filter): array => $tables->read($filter, $labels),
			'tables_unavailable', 'The firewall tables could not be read within the diagnostic limit.');
	}
}
