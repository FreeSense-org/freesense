<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use DOMDocument;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\ConfigurationStore;

/* A page reader whose answer depends on the authenticated caller. The router authorizes the page grant before it calls this. */
interface IdentityPageReader extends PageReader {
	/** @param array<string,string> $query */
	public function readFor(ConfigurationStore $store, DOMDocument $document, string $path, array $query, ApiIdentity $identity): ManagementResponse;
}
