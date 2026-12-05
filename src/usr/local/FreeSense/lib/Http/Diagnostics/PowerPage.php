<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use FreeSense\System\PowerControl;

/** Reads of Diagnostics > Reboot, Halt System and Factory Defaults: the options each page offers. */
final readonly class PowerPage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$data = match ($path) {
			'/api/v1' . PowerForm::REBOOT_PAGE => ['modes' => PowerControl::MODES],
			'/api/v1' . PowerForm::HALT_PAGE => [],
			'/api/v1' . FactoryDefaultsForm::PAGE => FactoryDefaultsForm::describe(FactoryDefaultsForm::standard($store)),
			default => null,
		};
		return $data === null ? ManagementResponse::error(404, 'not_found', 'Unknown page.') : new ManagementResponse(200, ['data' => $data]);
	}
}
