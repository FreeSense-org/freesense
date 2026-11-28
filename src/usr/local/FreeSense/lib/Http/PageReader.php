<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;

/* Serves the read operation of one catalogue page. The router authorizes the caller before it calls this. */
interface PageReader {
	/**
	 * @param string $path the matched /api/v1 path, including an editor sub-path and identifier
	 * @param array<string,string> $query the validated query parameters the page declares in `queryFields`
	 */
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse;
}
