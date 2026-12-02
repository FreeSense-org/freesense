<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\IdentityPageReader;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageCatalog;
use DOMDocument;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\RestApi\RestApiExplorer;
use FreeSense\System\RestApi\RestApiSettings;

/* Read operation of System > REST API > API Explorer and Guide: the endpoints the caller may use, generated from the registered routes. */
final readonly class RestApiExplorerPage implements IdentityPageReader {
	public function __construct(private string $prefix = '/usr/local') {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		return ManagementResponse::error(403, 'forbidden', 'The credential cannot access this resource.');
	}

	public function readFor(ConfigurationStore $store, DOMDocument $document, string $path, array $query, ApiIdentity $identity): ManagementResponse {
		return new ManagementResponse(200, ['data' => ['base' => PageCatalog::API_PREFIX, 'enabled' => RestApiSettings::read($document)->enabled,
			'username' => $identity->username, 'endpoints' => RestApiExplorer::endpoints($identity, $this->prefix)]]);
	}
}
