<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Upnp;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use FreeSense\System\Upnp\UpnpService;

/* Read operation of Services > UPnP IGD & PCP. */
final readonly class UpnpPage implements PageReader {
	public function __construct(private ?UpnpService $service = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		return new ManagementResponse(200, ['data' => UpnpForm::view($document, $this->service)]);
	}
}
