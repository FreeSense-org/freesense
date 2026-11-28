<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\OpenVpn;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Vpn\OpenVpn\StatusReport;

/** Read operation of Status > OpenVPN and the dashboard OpenVPN widget: servers with connected clients, peers and clients. */
final readonly class OpenVpnStatusPage implements PageReader {
	public function __construct(private ?StatusReport $report = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$data = PHP_OS === 'FreeBSD' || $this->report !== null ? ($this->report ?? new StatusReport())->read($document) : ['servers' => [], 'peers' => [], 'clients' => []];
		return new ManagementResponse(200, ['data' => $data + ['time' => time()]]);
	}
}
