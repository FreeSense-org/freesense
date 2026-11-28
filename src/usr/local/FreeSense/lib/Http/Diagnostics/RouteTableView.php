<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use FreeSense\Http\ManagementResponse;
use Closure;
use DOMDocument;
use FreeSense\Network\Routing\KernelRouteTable;
use FreeSense\Network\Routing\RouteTableFilter;

final class RouteTableView {
	public const string PAGE = '/diagnostics/routes';
	public const string PATH = '/api/v1/diagnostics/routes';

	public static function descriptor(DOMDocument $doc): array {
		return ['path'=>self::PATH,'encoding'=>'json','fields'=>RouteTableFilter::schema(),'interfaces'=>RouteTableFilter::interfaces($doc),
			'checks'=>RouteTableFilter::CHECKS,'rowLimits'=>[
				'presets'=>RouteTableFilter::PRESETS,'allLimit'=>RouteTableFilter::ALL_ROWS_LIMIT]];
	}

	public static function snapshot(DOMDocument $doc, string $uri, ?Closure $reader): ManagementResponse {
		$roles=RouteTableFilter::interfaces($doc);
		return DiagnosticSnapshot::read($uri, RouteTableFilter::schema(), static fn(array $query)=>RouteTableFilter::fromInput($query,$roles),
			$reader ?? (new KernelRouteTable())->read(...), 'routes_unavailable', 'The numeric routing table could not be read within the diagnostic limit.');
	}
}
