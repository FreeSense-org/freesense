<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dns;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dns\HostOverrideCatalog;

/* Read operation of the DNS host overrides page: the list at the page path, one editor below it. */
final readonly class HostOverridePage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		return $path === HostOverrideForm::PATH
			? new ManagementResponse(200, ['data' => HostOverrideCatalog::snapshot($document)])
			: HostOverrideForm::editor($document, $path);
	}
}
