<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use Throwable;

/** Status > Filter Reload: whether the running packet filter matches the saved configuration. */
final readonly class FilterReloadPage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		try {
			$state = PolicyActivation::forStore($store)->status();
			$data = ['available' => true, 'enabled' => $state['native']['enabled'], 'pending' => $state['pending_sha256'] !== null,
				'compiled' => $state['configured_sha256'] !== null, 'matches' => $state['configured_sha256'] !== null && $state['configured_sha256'] === $state['active_sha256'],
				'configured' => $state['configured_sha256'] === null ? null : substr($state['configured_sha256'], 0, 16),
				'active' => $state['active_sha256'] === null ? null : substr($state['active_sha256'], 0, 16)];
		} catch (Throwable) {
			$data = ['available' => false, 'enabled' => false, 'pending' => false, 'compiled' => false, 'matches' => false, 'configured' => null, 'active' => null];
		}
		return new ManagementResponse(200, ['data' => $data]);
	}
}
