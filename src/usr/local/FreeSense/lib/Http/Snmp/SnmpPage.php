<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Snmp;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use FreeSense\System\Snmp\SnmpService;

/* Read operation of Services > SNMP. */
final readonly class SnmpPage implements PageReader {
	public function __construct(private ?SnmpService $service = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		return new ManagementResponse(200, ['data' => SnmpForm::view($document, $this->service)]);
	}
}
