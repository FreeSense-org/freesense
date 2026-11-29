<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\IdentityPageReader;
use FreeSense\Http\ManagementResponse;
use DOMDocument;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\RestApi\RestApiListenerService;
use FreeSense\System\RestApi\RestApiListeners;
use FreeSense\System\RestApi\RestApiRequestLog;
use FreeSense\System\RestApi\RestApiSettings;

/** Read operation of Status > REST API (1.2 status_restapi.php): the last 24 hours, the listeners and the filtered request log. */
final readonly class RestApiStatusPage implements IdentityPageReader {
	public const string PAGE = '/status/rest-api';
	public const array QUERY = ['range' => 'enum:1h|24h|7d|all', 'q' => 'text:200', 'status' => 'enum:ok|failed|4xx|5xx|401|403|429',
		'method' => 'enum:get|post|put|patch|delete', 'listener' => 'text:8', 'kind' => 'enum:read|write', 'limit' => 'int:1:10000'];
	private const array RANGES = ['1h' => 3600, '24h' => 86400, '7d' => 604800, 'all' => 0];
	public const int STEP = 25;

	public function __construct(private ?RestApiRequestLog $log = null, private ?RestApiListenerService $service = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		return ManagementResponse::error(403, 'forbidden', 'The credential cannot access this resource.');
	}

	public function readFor(ConfigurationStore $store, DOMDocument $document, string $path, array $query, ApiIdentity $identity): ManagementResponse {
		$log = $this->log ?? new RestApiRequestLog();
		$service = $this->service ?? new RestApiListenerService();
		$settings = RestApiSettings::read($document);
		$now = time();
		$entries = $log->entries();
		$range = self::RANGES[$query['range'] ?? '24h'];
		$matches = RestApiRequestLog::filter($entries, ['since' => $range === 0 ? 0 : $now - $range, 'method' => strtoupper($query['method'] ?? '')] + $query);
		$states = RestApiListeners::served($document) === [] ? [] : $service->status();
		$names = ['gui' => 'WebGUI port'];
		$listeners = [];
		foreach (RestApiListeners::served($document) as $listener) {
			$names[$listener->id] = $listener->name();
			$state = $states[$listener->id] ?? [];
			$listeners[] = ['name' => $listener->name(), 'state' => $listener->enable ? (string)($state['state'] ?? 'not_started') : 'disabled',
				'error' => (string)($state['error'] ?? ''), 'readonly' => $listener->readonly, 'enable' => $listener->enable,
				'listening' => array_map(static fn(string $address): string => (str_contains($address, ':') ? "[$address]" : $address) . ':' . $listener->port,
					$state['addresses'] ?? [])];
		}
		return new ManagementResponse(200, ['data' => [
			'enabled' => $settings->enabled, 'guiapi' => $settings->guiApi, 'level' => $settings->logLevel, 'days' => $settings->logDays,
			'megabytes' => $settings->logMegabytes, 'bytes' => $log->size(),
			// Entry times are shown in the firewall's local time, like the rest of the WebUI.
			'offset' => (int)date('Z', $now),
			'manage' => $identity->allows(ApiPermission::RestApiSettings), 'listeners' => $listeners, 'states' => RestApiListenerService::STATES,
			'names' => $names, 'summary' => RestApiRequestLog::summary($entries, $now), 'total' => count($matches), 'step' => self::STEP,
			'entries' => array_slice($matches, 0, (int)($query['limit'] ?? self::STEP))]]);
	}
}
