<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Misc\MemoryBudget;
use FreeSense\System\Misc\MiscSettings;

/* Read operation of System > Advanced > Miscellaneous: the saved values without the proxy password, notes and memory limits. */
final readonly class MiscSettingsPage implements PageReader {
	public function __construct(private MemoryBudget $memory = new MemoryBudget()) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$available = $this->memory->available();
		return new ManagementResponse(200, ['data' => MiscSettings::view($document) + [
			'deferred' => MiscSettings::DEFERRED,
			'held' => MiscSettings::held($document),
			'memory' => $available === null ? null : ['ram' => $available['ram'], 'withSwap' => $available['withSwap']],
		]]);
	}
}
