<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use FreeSense\Http\ManagementResponse;
use Closure;
use DOMDocument;
use FreeSense\Firewall\Diagnostics\StateFilter;
use FreeSense\Firewall\Diagnostics\StateTable;

/** Authorized local state-table reads and their shared browser filter declaration. */
final class StateTableView {
	public const string PAGE = '/diagnostics/states';
	public const string PATH = '/api/v1/diagnostics/states';

	public static function descriptor(DOMDocument $doc): array {
		$roles = StateFilter::interfaces($doc);
		return ['path' => self::PATH, 'encoding' => 'json', 'fields' => StateFilter::schema($roles), 'checks' => StateFilter::checks($roles),
			'interfaces' => $roles];
	}

	public static function snapshot(DOMDocument $doc, string $uri, ?Closure $reader): ManagementResponse {
		$roles = StateFilter::interfaces($doc);
		return DiagnosticSnapshot::read($uri, StateFilter::schema($roles), static fn(array $values) => StateFilter::fromInput($values, $roles),
			$reader ?? (new StateTable())->read(...), 'states_unavailable', 'The firewall state table is unavailable. Refresh to try again.');
	}
}
