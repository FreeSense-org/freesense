<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\PppServer;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;

/* Read operation of Services > PPPoE Server: the list at the page path, one editor below it. */
final readonly class PppoeServerPage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		return $path === PppoeServerForm::PATH ? PppoeServerForm::listing($document) : PppoeServerForm::editor($document, $path);
	}
}
