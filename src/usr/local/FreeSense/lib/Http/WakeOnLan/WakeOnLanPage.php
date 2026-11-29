<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\WakeOnLan;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use FreeSense\WakeOnLan\WakeDevices;

/* Read operation of Services > Wake-on-LAN and of the dashboard widget: the saved devices and the assigned interfaces. */
final readonly class WakeOnLanPage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		return new ManagementResponse(200, ['data' => ['revision' => WakeDevices::revision($document),
			'devices' => WakeDevices::all($document), 'interfaces' => (object)WakeDevices::interfaces($document)]]);
	}
}
