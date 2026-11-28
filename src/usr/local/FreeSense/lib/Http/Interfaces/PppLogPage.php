<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;

use FreeSense\Vpn\PppServer\PppLogs;

/* Read operation of Status > System Logs > PPPoE/L2TP Server: one of the four pinned views, newest first. */
final readonly class PppLogPage implements PageReader {
	public const string PAGE = '/status/logs/vpn';
	public const string PATH = '/api/v1' . self::PAGE;

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$view = $query['view'] ?? 'pppoe-logins';
		$limit = (int)($query['limit'] ?? 500);
		try {
			return new ManagementResponse(200, ['data' => (new PppLogs())->read($view, $limit, $query['filter'] ?? '')]);
		} catch (\InvalidArgumentException) {
			return ManagementResponse::error(422, 'invalid_query', 'Choose one of the PPPoE/L2TP log views.');
		}
	}
}
