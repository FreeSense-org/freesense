<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;

/* Read operation of Interfaces > PPPs: the list at the page path, one editor (with link and provider choices) below it. */
final readonly class PppPage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		return $path === PppForm::PATH ? PppForm::listing($document) : PppForm::editor($document, $path, $query);
	}
}
