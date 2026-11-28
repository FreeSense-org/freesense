<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use FreeSense\Http\ManagementResponse;
use Closure;
use FreeSense\Network\Routing\RouteTableFilter;
use FreeSense\Network\Diagnostics\SocketFilter;
use FreeSense\Network\Diagnostics\SocketTable;

/** Diagnostics > Sockets: an authorized, bounded read of the open sockets of one address family. */
final class SocketView {
	public const string PAGE = '/diagnostics/sockets';
	public const string PATH = '/api/v1' . self::PAGE;
	public const array PATHS = [self::PAGE, self::PATH];

	public static function descriptor(): array {
		return ['path' => self::PATH, 'encoding' => 'json', 'fields' => SocketFilter::schema(), 'interfaces' => (object)[],
			'checks' => SocketFilter::CHECKS,
			'rowLimits' => ['presets' => RouteTableFilter::PRESETS, 'allLimit' => RouteTableFilter::ALL_ROWS_LIMIT]];
	}

	public static function snapshot(string $uri, ?Closure $reader): ManagementResponse {
		return DiagnosticSnapshot::read($uri, SocketFilter::schema(), SocketFilter::fromInput(...),
			$reader ?? (new SocketTable())->read(...), 'sockets_unavailable', 'The socket table could not be read within the diagnostic limit.');
	}
}
