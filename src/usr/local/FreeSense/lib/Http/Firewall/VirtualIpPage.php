<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;

/* Read operation of the Virtual IPs page: the list at the page path, one editor below it. */
final readonly class VirtualIpPage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		return $path === VirtualIpForm::PATH ? VirtualIpForm::listing($store, $document) : VirtualIpForm::editor($document, $path);
	}
}
