<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use DOMXPath;
use FreeSense\Auth\LocalPrivileges;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\RestApi\RestApiListenerService;
use FreeSense\System\RestApi\RestApiListeners;
use FreeSense\System\RestApi\RestApiRequestLog;
use FreeSense\System\RestApi\RestApiSettings;
use InvalidArgumentException;

/** Read operation of System > REST API > Settings: the saved values and the pinned at-a-glance tiles. */
final readonly class RestApiSettingsPage implements PageReader {
	public function __construct(private ?RestApiListenerService $listeners = null, private ?RestApiRequestLog $log = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$listeners = RestApiListeners::all($document);
		$states = $listeners === [] ? [] : ($this->listeners ?? new RestApiListenerService())->status();
		$running = count(array_filter($listeners, static fn($listener): bool => $listener->enable && ($states[$listener->id]['state'] ?? '') === 'running'));
		return new ManagementResponse(200, ['data' => RestApiSettings::draft($document) + [
			'levels' => RestApiSettings::LEVELS, 'limits' => ['days' => RestApiSettings::MAX_DAYS, 'megabytes' => RestApiSettings::MAX_MEGABYTES],
			'httpPort' => RestApiSettings::HTTP_PORT, 'summary' => ['http' => RestApiListeners::plain($document) === null ? null
				: (($this->listeners ?? new RestApiListenerService())->status()[RestApiListeners::HTTP_ID] ?? []) + ['state' => 'not_started'], 'listeners' => ['total' => count($listeners), 'running' => $running], 'users' => self::usersWithAccess($document),
				'keys' => self::keys($document, time()), 'logBytes' => ($this->log ?? new RestApiRequestLog())->size()]]]);
	}

	/** @return list<string> enabled local users who hold "REST API access" */
	public static function usersWithAccess(DOMDocument $document, ?int $now = null): array {
		$xpath = new DOMXPath($document);
		$names = [];
		foreach ($xpath->query('/freesense/system/user/name') as $node) {
			try {
				$owner = LocalPrivileges::resolve($xpath, $node->textContent, $now ?? time());
			} catch (InvalidArgumentException) {
				continue;
			}
			if (in_array('page-system-restapi-keys', $owner?->grants ?? [], true)) {
				$names[] = $node->textContent;
			}
		}
		natcasesort($names);
		return array_values($names);
	}

	/** @return array{active:int,total:int} the API keys, without the WebUI's own browser sessions */
	private static function keys(DOMDocument $document, int $now): array {
		$xpath = new DOMXPath($document);
		$keys = $xpath->query('/freesense/restapi/apitoken[not(session) and not(managed)]');
		$active = 0;
		foreach ($keys as $key) {
			$expires = $xpath->evaluate('string(expires)', $key);
			if (!$xpath->evaluate('boolean(revoked)', $key) && ($expires === '' || (int)$expires > $now)) {
				$active++;
			}
		}
		return ['active' => $active, 'total' => $keys->length];
	}
}
