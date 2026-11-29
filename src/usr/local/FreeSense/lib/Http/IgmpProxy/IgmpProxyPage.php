<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\IgmpProxy;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use FreeSense\System\Igmpproxy\IgmpProxyService;

/* Read operation of Services > IGMP Proxy. */
final readonly class IgmpProxyPage implements PageReader {
	public function __construct(private ?IgmpProxyService $service = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		return new ManagementResponse(200, ['data' => IgmpProxyForm::view($document, $this->service)]);
	}
}
