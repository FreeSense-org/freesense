<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Ipsec;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Vpn\Ipsec\IpsecSection;
use FreeSense\Vpn\Ipsec\IpsecService;
use FreeSense\Vpn\Ipsec\IpsecStatus;
use FreeSense\Vpn\Ipsec\NativeIpsecHost;
use FreeSense\Vpn\Ipsec\SetkeyDump;
use FreeSense\Vpn\Ipsec\ViciClient;
use Throwable;

/**
 * Read operations of Status > IPsec: Overview (IKE and child SAs from VICI with the configured tunnels that are down),
 * Leases (mobile pools from VICI), SADs and SPDs (kernel tables from setkey). A stopped daemon gives an empty, labelled
 * answer instead of an error, like the pinned pages showed an empty table.
 */
final readonly class IpsecStatusPage implements PageReader {
	public function __construct(private ?ViciClient $vici = null, private ?SetkeyDump $setkey = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$base = '/api/v1' . IpsecControlForm::PAGE;
		$ipsec = new IpsecSection($document);
		$native = PHP_OS === 'FreeBSD';
		$vici = $this->vici ?? new ViciClient();
		$running = $native && $vici->available();
		$common = ['running' => $running, 'installed' => IpsecService::installed(), 'enabled' => $ipsec->enabled()];
		try {
			if ($path === $base) {
				$events = $running ? $vici->stream('list-sas', 'list-sa') : [];
				$status = new IpsecStatus($ipsec, new NativeIpsecHost($document, IpsecTunnelForm::snapshot()));
				return new ManagementResponse(200, ['data' => $status->overview(IpsecStatus::flatten($events)) + $common]);
			}
			if ($path === $base . '/leases') {
				$pools = $running && $ipsec->clientEnabled() ? $vici->request('get-pools', ['leases' => 'yes']) : [];
				return new ManagementResponse(200, ['data' => ['pools' => IpsecStatus::leases($pools), 'mobile' => $ipsec->clientEnabled()] + $common]);
			}
			if ($path === $base . '/sad') {
				return new ManagementResponse(200, ['data' => ['rows' => $native ? ($this->setkey ?? new SetkeyDump())->associations() : []] + $common]);
			}
			if ($path === $base . '/spd') {
				return new ManagementResponse(200, ['data' => ['rows' => $native ? ($this->setkey ?? new SetkeyDump())->policies() : []] + $common]);
			}
		} catch (Throwable $error) {
			return ManagementResponse::error(503, 'service_unavailable', 'The IPsec status could not be read: ' . $error->getMessage());
		}
		return ManagementResponse::error(404, 'not_found', 'Unknown IPsec status page.');
	}
}
