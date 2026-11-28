<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Update;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\BootEnvironments\BootEnvironmentSettings;

/** Read operation of System > Boot Environments > Settings: the saved settings with an edit revision. */
final readonly class BootEnvironmentSettingsPage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		if ($path !== BootEnvironmentSettingsForm::PATH) {
			return ManagementResponse::error(404, 'not_found', 'No such resource.');
		}
		return new ManagementResponse(200, ['data' => BootEnvironmentSettings::draft($document)]);
	}
}
