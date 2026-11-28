<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\RestApi;

use DOMDocument;
use DOMXPath;
use FreeSense\Management\WebUiSettings;
use Throwable;

/**
 * Read-only view of System > REST API > Listeners. 2.0 serves the API and the WebUI from one TLS listener on the LAN
 * (`lan_webui`, changed on the console). The pinned extra listeners (`restapi/apilistener`) are kept in an imported
 * configuration but nothing serves them; the view only counts them.
 */
final class RestApiListeners {
	/** @return array{listeners:list<array<string,mixed>>,imported:int} */
	public static function view(DOMDocument $document): array {
		try {
			$web = WebUiSettings::resolve($document);
			$listener = ['id' => 'webui', 'name' => 'WebUI and REST API', 'state' => $web->state->value, 'address' => $web->address, 'port' => $web->port,
				'url' => $web->url(), 'source' => $web->client, 'device' => $web->device, 'note' => $web->explain()];
		} catch (Throwable) {
			$listener = ['id' => 'webui', 'name' => 'WebUI and REST API', 'state' => 'unavailable', 'address' => null, 'port' => null, 'url' => null,
				'source' => null, 'device' => null, 'note' => 'The WebUI settings could not be read.'];
		}
		return ['listeners' => [$listener], 'imported' => (int)(new DOMXPath($document))->evaluate('count(/freesense/restapi/apilistener)')];
	}
}
