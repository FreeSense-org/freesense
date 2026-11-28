<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Sysctl\TunableService;

/* Read operation of System > Advanced > System Tunables: the merged list at the page path. Add and edit use a dialog on the list. */
final readonly class SystemTunablesPage implements PageReader {
	public function __construct(private ?TunableService $service = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$service = $this->service ?? TunableService::standard($store->directory);
		if ($path === SystemTunableForm::PATH) {
			return new ManagementResponse(200, ['data' => $service->snapshot($document)]);
		}
		return ManagementResponse::error(404, 'not_found', 'No such resource.');
	}
}
