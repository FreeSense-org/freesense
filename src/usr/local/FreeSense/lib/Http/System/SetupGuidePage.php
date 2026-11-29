<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use Closure;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\GeneralSettings;
use FreeSense\System\SetupGuide\ManagementAddressGuard;
use FreeSense\System\SetupGuide\SetupGuide;
use FreeSense\System\SetupGuide\SetupGuideMarker;
use FreeSense\System\TimezoneCatalog;

/* Read operation of System > Setup Guide: the saved values as prefilled answers (no passwords), choices and the pending states. */
final readonly class SetupGuidePage implements PageReader {
	/** @param ?Closure(): array $devices observed ports */
	public function __construct(private ?Closure $devices = null, private TimezoneCatalog $zones = new TimezoneCatalog()) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$guide = new SetupGuide();
		$current = $guide->current($document, ($this->devices ?? static fn(): array => (new SnapshotCollector())->collect()->devices)());
		$zones = array_values(array_unique([...$this->zones->names(), GeneralSettings::DEFAULT_TIMEZONE]));
		sort($zones, SORT_STRING);
		$record = (new ManagementAddressGuard($store->directory))->read();
		return new ManagementResponse(200, ['data' => ['revision' => $guide->revision($document)] + $current + [
			'timezones' => array_map(static fn(string $name): array => ['value' => $name, 'label' => TimezoneCatalog::label($name)], $zones),
			'resolutions' => GeneralSettings::DNS_RESOLUTION,
			'pending' => (new SetupGuideMarker($store->directory))->pending(),
			'guard' => $record === null ? null : ['armed' => $record['deadline'] !== null,
				'seconds' => $record['deadline'] === null ? null : max(0, $record['deadline'] - time()),
				'oldUrl' => $record['oldUrl'], 'newUrl' => $record['newUrl'], 'minutes' => ManagementAddressGuard::MINUTES],
		]]);
	}
}
