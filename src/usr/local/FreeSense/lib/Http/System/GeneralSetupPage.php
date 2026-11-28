<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\GeneralSettingsEditor;
use FreeSense\System\GeneralSettings;

/* Read operation of System > General Setup: the saved settings, their revision and any advice that applies to them. */
final readonly class GeneralSetupPage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$settings = GeneralSettings::fromDocument($document);
		return new ManagementResponse(200, ['data' => ['revision' => $settings->revision()] + $settings->record()
			+ ['warnings' => GeneralSettingsEditor::warnings($settings)]]);
	}
}
