<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use FreeSense\Http\ManagementResponse;
use Closure;
use DOMDocument;
use FreeSense\Firewall\Diagnostics\PfInfoFilter;
use FreeSense\Firewall\Diagnostics\PfInfoReport;
use FreeSense\Firewall\PfListLimit;
use FreeSense\Firewall\Diagnostics\PfTop;
use FreeSense\Firewall\Diagnostics\PfTopFilter;
use FreeSense\Firewall\Diagnostics\SourceTracking;
use FreeSense\Firewall\Diagnostics\SourceTrackingFilter;
use FreeSense\Firewall\Diagnostics\StatesSummary;
use FreeSense\Firewall\Diagnostics\StatesSummaryFilter;
use FreeSense\Network\Gateways\GatewayLoadBalancing;
use InvalidArgumentException;

/**
 * Diagnostics > pfInfo, pfTop, States Summary and States > Source Tracking: one read operation per page,
 * each over a bounded native source. Readers are closures so tests supply recorded output.
 */
final class PfDiagnosticsView {
	public const string INFO_PAGE = '/diagnostics/pf-info';
	public const string INFO_PATH = '/api/v1' . self::INFO_PAGE;
	public const string TOP_PAGE = '/diagnostics/pf-top';
	public const string TOP_PATH = '/api/v1' . self::TOP_PAGE;
	public const string SUMMARY_PAGE = '/diagnostics/states-summary';
	public const string SUMMARY_PATH = '/api/v1' . self::SUMMARY_PAGE;
	public const string SOURCES_PAGE = '/diagnostics/states/sources';
	public const string SOURCES_PATH = '/api/v1' . self::SOURCES_PAGE;
	public const string SCRIPT = '/assets/diagnostics/pf.js';
	public const array PAGES = [self::INFO_PAGE, self::TOP_PAGE, self::SUMMARY_PAGE, self::SOURCES_PAGE];
	public const array PATHS = [self::INFO_PATH, self::TOP_PATH, self::SUMMARY_PATH, self::SOURCES_PATH];

	private static function descriptor(string $path, array $fields, bool $limits): array {
		return ['path' => $path, 'encoding' => 'json', 'fields' => $fields, 'checks' => [], 'interfaces' => (object)[]]
			+ ($limits ? ['rowLimits' => PfListLimit::descriptor()] : []);
	}

	public static function descriptors(): array {
		return [
			'pfInfo' => self::descriptor(self::INFO_PATH, PfInfoFilter::schema(), true),
			'pfTop' => self::descriptor(self::TOP_PATH, PfTopFilter::schema(), false),
			'statesSummary' => self::descriptor(self::SUMMARY_PATH, StatesSummaryFilter::schema(), true),
			'sourceTracking' => self::descriptor(self::SOURCES_PATH, SourceTrackingFilter::schema(), true),
		];
	}

	public static function info(string $uri, ?Closure $reader): ManagementResponse {
		return DiagnosticSnapshot::read($uri, PfInfoFilter::schema(), PfInfoFilter::fromInput(...),
			$reader ?? (new PfInfoReport())->read(...), 'pf_info_unavailable', 'The packet filter statistics are unavailable. Refresh to try again.');
	}

	public static function top(string $uri, ?Closure $reader): ManagementResponse {
		return DiagnosticSnapshot::read($uri, PfTopFilter::schema(), PfTopFilter::fromInput(...),
			$reader ?? (new PfTop())->read(...), 'pf_top_unavailable', 'The packet filter views are unavailable. Refresh to try again.');
	}

	public static function summary(string $uri, ?Closure $reader): ManagementResponse {
		return DiagnosticSnapshot::read($uri, StatesSummaryFilter::schema(), StatesSummaryFilter::fromInput(...),
			$reader ?? (new StatesSummary())->read(...), 'states_summary_unavailable', 'The state summary is unavailable. Refresh to try again.');
	}

	public static function sources(DOMDocument $doc, string $uri, ?Closure $reader): ManagementResponse {
		try {
			$sticky = GatewayLoadBalancing::draft($doc)['sticky'];
		} catch (InvalidArgumentException) {
			$sticky = false;
		}
		return DiagnosticSnapshot::read($uri, SourceTrackingFilter::schema(), SourceTrackingFilter::fromInput(...),
			static fn(SourceTrackingFilter $filter): array => $reader === null ? (new SourceTracking())->read($filter, $sticky) : $reader($filter, $sticky),
			'source_tracking_unavailable', 'The source tracking table is unavailable. Refresh to try again.');
	}
}
