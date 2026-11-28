<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Update;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\BootEnvironments\BootEnvironmentSettings;
use FreeSense\System\Update\SystemUpdate;
use FreeSense\System\Update\UpdateSettings;

/**
 * Read operation of System > Update > System Update: installed and available version, pkg's plan against the signed system
 * repositories (catalogues on disk, no network), the "what is new" notes the repository carries, the reboot-required state and the
 * state and log of the one background job (polled from a byte offset).
 */
final readonly class SystemUpdatePage implements PageReader {
	public const array QUERY = ['offset' => 'int:0:999999999999999'];

	public function __construct(private ?SystemUpdate $update = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		if ($path !== SystemUpdateForm::PATH) {
			return ManagementResponse::error(404, 'not_found', 'No such resource.');
		}
		$update = $this->update ?? SystemUpdate::standard();
		$data = $update->state(UpdateSettings::read($document));
		$data['automaticBootEnvironments'] = BootEnvironmentSettings::read($document)->enabled;
		$data['log'] = $update->job()->log((int)($query['offset'] ?? 0));
		return new ManagementResponse(200, ['data' => $data]);
	}
}
