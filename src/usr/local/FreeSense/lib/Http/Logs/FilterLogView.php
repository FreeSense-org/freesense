<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Logs;

use FreeSense\Http\Diagnostics\DiagnosticSnapshot;
use FreeSense\Http\Firewall\RuleAccess;
use FreeSense\Http\ManagementResponse;
use DOMDocument;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Validation\InvalidField;
use FreeSense\Web\LogDisplay;
use FreeSense\Firewall\FilterLog\FilterLog;
use FreeSense\Firewall\FilterLog\FilterLogFilter;
use FreeSense\Firewall\FilterLog\FilterLogRotation;
use FreeSense\Network\Interfaces\InterfaceBinding;

final class FilterLogView {
	public const string PAGE = '/status/logs/firewall';
	public const string PATH = '/api/v1/logs/firewall';

	public const string LIVE_PAGE = self::PAGE . '/live';
	public const string LIVE_PATH = self::PATH . '/live';
	public const string SUMMARY_PAGE = self::PAGE . '/summary';
	public const string SUMMARY_PATH = self::PATH . '/summary';

	public static function descriptor(DOMDocument $doc, bool $live = false): array {
		$roles = InterfaceBinding::diagnosticAssignments($doc);
		return ['path'=>$live ? self::LIVE_PATH : self::PATH, 'encoding'=>'json',
			'fields'=>FilterLogFilter::schema($roles,LogDisplay::firewall($doc,$live)['limit']), 'interfaces'=>$roles];
	}

	public static function summary(DOMDocument $doc, string $uri): ManagementResponse {
		$labels = array_flip(InterfaceBinding::diagnosticAssignments($doc));
		return DiagnosticSnapshot::read($uri, [], static fn(array $values): array => [],
			static fn(array $filter): array => (new FilterLog())->summary($labels,FilterLogRotation::retained($doc)),
			'filter_log_unavailable', 'The private firewall log is unavailable. Refresh to try again.');
	}

	/** Only decorate the display projection with current descriptions visible through the operator's rule grant. */
	private static function descriptions(DOMDocument $doc, ApiIdentity $user): array {
		if (!$user->allows(ApiPermission::FirewallRules)) return [];
		$draft = RuleAccess::draft($doc,$user);
		$result = [];
		foreach ($draft['rules'] as $row) {
			$tracker = $draft['trackers'][$row['id']] ?? null;
			if ($tracker !== null && isset($row['description'])) $result[$tracker] = $row['description'];
		}
		return $result;
	}

	public static function snapshot(DOMDocument $doc, string $uri, ApiIdentity $user, bool $live): ManagementResponse {
		$roles = InterfaceBinding::diagnosticAssignments($doc);
		$fields = FilterLogFilter::schema($roles) + ['presentation'=>['type'=>'enum','choices'=>['display'],'required'=>false]];
		return DiagnosticSnapshot::read($uri, $fields, static function (array $values) use ($roles,$doc,$live): array {
			$policy = null;
			if (isset($values['presentation'])) {
				if ($values['presentation'] !== 'display') throw new InvalidField('presentation','Unknown log presentation.');
				$policy = LogDisplay::firewall($doc,$live);
				unset($values['presentation']);
			}
			return [FilterLogFilter::fromInput($values,$roles,$policy['limit'] ?? 50),$policy];
		}, static function (array $request) use ($doc,$user): array {
			[$filter,$policy] = $request;
			$descriptions = $policy !== null && !$policy['raw'] && $policy['descriptions'] !== 'off' ? self::descriptions($doc,$user) : [];
			$result = (new FilterLog())->read($filter,$policy['raw'] ?? false,$descriptions);
			if ($policy !== null) {
				if (!$policy['newestFirst']) $result['rows'] = array_reverse($result['rows']);
				$result['display'] = $policy;
			}
			return $result;
		}, 'filter_log_unavailable', 'The private firewall log is unavailable. Refresh to try again.');
	}
}
