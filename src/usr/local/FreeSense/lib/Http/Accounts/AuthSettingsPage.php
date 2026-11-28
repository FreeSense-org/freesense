<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Accounts;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Auth\Servers\AuthServers;
use FreeSense\Auth\Servers\ConfiguredCaRefids;
use FreeSense\Auth\Servers\WebGuiAuthSettings;
use FreeSense\Config\ConfigurationStore;

/* Read operation of System > User Manager > Settings: the saved values, a revision, and the servers the sign-in can use. */
final readonly class AuthSettingsPage implements PageReader {
	public function __construct(private ?AuthServers $servers = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$servers = $this->servers ?? new AuthServers(new ConfiguredCaRefids());
		$choices = [];
		foreach ($servers->all($document) as $server) {
			$choices[$server->name()] = $server->name() . ' (' . strtoupper($server->type()) . ')';
		}
		$choices[AuthServers::LOCAL] = AuthServers::LOCAL;
		return new ManagementResponse(200, ['data' => WebGuiAuthSettings::draft($document) + ['servers' => $choices,
			'limits' => ['timeout' => WebGuiAuthSettings::MAX_TIMEOUT_MINUTES, 'refresh' => WebGuiAuthSettings::MAX_REFRESH_SECONDS],
			'defaults' => ['timeout' => WebGuiAuthSettings::DEFAULT_TIMEOUT_MINUTES, 'refresh' => WebGuiAuthSettings::DEFAULT_REFRESH_SECONDS]]]);
	}
}
