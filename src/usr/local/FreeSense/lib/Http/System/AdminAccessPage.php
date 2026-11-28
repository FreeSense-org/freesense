<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Admin\ConsoleFacts;

/* Read operation of System > Advanced > Admin Access: the saved values, the edit revision and the listener port. No secrets. */
final readonly class AdminAccessPage implements PageReader {
	public function __construct(private ?ConsoleFacts $console = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		return new ManagementResponse(200, ['data' => AdminAccessForm::page($document, $this->console)]);
	}
}
