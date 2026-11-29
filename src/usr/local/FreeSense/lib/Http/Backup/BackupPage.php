<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Backup;

use DOMDocument;
use FreeSense\Config\Backup\BackupArea;
use FreeSense\Config\Backup\BackupBuilder;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;

/* Read operation of Diagnostics > Backup & Restore: area names only, never configuration contents. */
final readonly class BackupPage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$rows = static fn(array $areas): array => array_map(static fn(BackupArea $area): array =>
			['value' => $area->value, 'label' => $area->label(), 'extra' => $area->extraData() !== null], $areas);
		return new ManagementResponse(200, ['data' => ['present' => $rows(BackupBuilder::presentAreas($document)),
			'areas' => $rows(BackupArea::cases())]]);
	}
}
