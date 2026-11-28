<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Update;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Update\UpdateChannelCatalog;
use FreeSense\System\Update\UpdateSettings;

/* Read operation of System > Update > Settings: the saved settings with an edit revision, the offered channels and the running version. */
final readonly class UpdateSettingsPage implements PageReader {
	public function __construct(private ?UpdateChannelCatalog $catalog = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		if ($path !== UpdateSettingsForm::PATH) {
			return ManagementResponse::error(404, 'not_found', 'No such resource.');
		}
		$catalog = $this->catalog ?? UpdateChannelCatalog::standard();
		return new ManagementResponse(200, ['data' => UpdateSettings::draft($document) + $catalog->model(UpdateSettings::read($document))]);
	}
}
