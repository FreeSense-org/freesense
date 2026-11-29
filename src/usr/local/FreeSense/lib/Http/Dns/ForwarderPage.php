<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dns;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dns\Forwarder\ForwarderOverrides;
use FreeSense\Dns\Forwarder\ForwarderService;
use FreeSense\Dns\Forwarder\ForwarderSettings;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;

/* Read operation of the three DNS Forwarder tabs: saved settings and overrides, the edit revision and the service state. */
final readonly class ForwarderPage implements PageReader {
	public function __construct(private ?ForwarderService $service = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$service = $this->service ?? ForwarderService::standard();
		$settings = ForwarderSettings::fromDocument($document);
		$flags = [];
		foreach (ForwarderSettings::FLAGS as $name) $flags[$name] = $settings->flag($name);
		return new ManagementResponse(200, ['data' => ['revision' => ForwarderSettings::revision($document)] + $flags
			+ ['port' => $settings->port, 'interface' => $settings->interfaces, 'custom_options' => $settings->customOptions,
				'running' => $service->running(), 'installed' => $service->installed(),
				'hosts' => ForwarderOverrides::hosts($document), 'domains' => ForwarderOverrides::domains($document)]]);
	}
}
