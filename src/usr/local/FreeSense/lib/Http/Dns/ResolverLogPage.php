<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dns;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dns\ResolverLog;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;

/* Read operation of Status > System Logs > DNS Resolver: newest first, with a text filter. */
final readonly class ResolverLogPage implements PageReader {
	public const string PAGE = '/status/logs/resolver';

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		return new ManagementResponse(200, ['data' => (new ResolverLog())->read($query['filter'] ?? '', (int)($query['limit'] ?? ResolverLog::DEFAULT_ROWS))]);
	}
}
