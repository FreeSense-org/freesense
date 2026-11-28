<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\RestApi\RestApiSettings;

/* Read operation of System > REST API > Settings: the saved values, a revision, and the choices of the request log. */
final readonly class RestApiSettingsPage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		return new ManagementResponse(200, ['data' => RestApiSettings::draft($document) + ['levels' => RestApiSettings::LEVELS,
			'limits' => ['days' => RestApiSettings::MAX_DAYS, 'megabytes' => RestApiSettings::MAX_MEGABYTES]]]);
	}
}
