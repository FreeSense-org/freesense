<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Update;

use DateTimeImmutable;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Update\UpdateRunnerFactory;
use FreeSense\System\Update\DeviceTimezone;
use FreeSense\System\Update\UpdateChannelCatalog;
use FreeSense\System\Update\UpdateRunner;
use FreeSense\System\Update\UpdateSettings;

/**
 * Read operation of System > Update > Update Settings: the saved policy with an edit revision, the offered channels, the running
 * version, the state of the last check (read from the updater's state, no network) and the time of the next scheduled check.
 */
final readonly class UpdateSettingsPage implements PageReader {
	public function __construct(private ?UpdateChannelCatalog $catalog = null, private ?UpdateRunner $runner = null, private ?DateTimeImmutable $now = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		if ($path !== UpdateSettingsForm::PATH) {
			return ManagementResponse::error(404, 'not_found', 'No such resource.');
		}
		$catalog = $this->catalog ?? UpdateChannelCatalog::standard();
		$settings = UpdateSettings::read($document);
		$status = ($this->runner ?? UpdateRunnerFactory::standard($store))->status();
		return new ManagementResponse(200, ['data' => UpdateSettings::draft($document) + $catalog->model($settings)
			+ ['status' => $status->toArray(), 'nextCheck' => $settings->policy->nextCheckSlot($this->now ?? new DateTimeImmutable('now', DeviceTimezone::read($document)))?->getTimestamp()]]);
	}
}
