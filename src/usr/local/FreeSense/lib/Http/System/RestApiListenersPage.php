<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\RestApi\RestApiListeners;

/* Read operation of System > REST API > Listeners: the listener that serves the API, read only. */
final readonly class RestApiListenersPage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		return new ManagementResponse(200, ['data' => RestApiListeners::view($document)]);
	}
}
