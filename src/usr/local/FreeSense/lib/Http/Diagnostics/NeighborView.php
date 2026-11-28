<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use FreeSense\Http\ManagementResponse;
use Closure;
use DOMDocument;
use FreeSense\Network\Diagnostics\NeighborFilter;
use FreeSense\Network\Diagnostics\NeighborTable;
use FreeSense\Network\Routing\RouteTableFilter;

/** Diagnostics > ARP Table and NDP Table: authorized, bounded reads of the kernel neighbor caches. */
final class NeighborView {
	public const string ARP_PAGE = '/diagnostics/arp';
	public const string NDP_PAGE = '/diagnostics/ndp';
	public const string ARP_PATH = '/api/v1' . self::ARP_PAGE;
	public const string NDP_PATH = '/api/v1' . self::NDP_PAGE;
	/** Pages and reads whose query is validated after authorization, by the diagnostic reader itself. */
	public const array PATHS = [self::ARP_PAGE, self::NDP_PAGE, self::ARP_PATH, self::NDP_PATH];

	public static function descriptor(string $kind, DOMDocument $doc): array {
		return ['path' => $kind === 'arp' ? self::ARP_PATH : self::NDP_PATH, 'encoding' => 'json', 'fields' => NeighborFilter::schema($kind),
			'interfaces' => RouteTableFilter::interfaces($doc), 'checks' => NeighborFilter::CHECKS,
			'rowLimits' => ['presets' => RouteTableFilter::PRESETS, 'allLimit' => RouteTableFilter::ALL_ROWS_LIMIT]];
	}

	public static function snapshot(string $kind, DOMDocument $doc, string $uri, ?Closure $reader): ManagementResponse {
		$roles = RouteTableFilter::interfaces($doc);
		return DiagnosticSnapshot::read($uri, NeighborFilter::schema($kind), static fn(array $query) => NeighborFilter::fromInput($kind, $query, $roles),
			$reader ?? (new NeighborTable($kind))->read(...), $kind . '_unavailable',
			'The kernel ' . strtoupper($kind) . ' table could not be read within the diagnostic limit.');
	}
}
