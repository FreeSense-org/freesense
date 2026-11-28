<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Networking\DuidFile;
use FreeSense\System\Networking\NetworkingSettings;

/* Read operation of System > Advanced > Networking: the stored switches, the DUID split into its editor fields, and notes. */
final readonly class AdvancedNetworkPage implements PageReader {
	public function __construct(private DuidFile $detected = new DuidFile()) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$settings = NetworkingSettings::fromDocument($document);
		$data = $settings->flags + [
			'revision' => $settings->revision(),
			'ipv6duidtype' => '0', 'global-v6duid' => '', 'ipv6duidllt_time' => '', 'ipv6duidllt_ll' => '', 'ipv6duiden_en' => '',
			'ipv6duiden_id' => '', 'ipv6duidll' => '', 'ipv6duiduuid' => '',
			'detectedDuid' => $this->detected->detected(),
			'deferred' => NetworkingSettings::DEFERRED,
			'kept' => NetworkingSettings::keptWithoutEditor($document),
		];
		if ($settings->duid !== null) {
			$data['global-v6duid'] = $settings->duid->value;
			$data = $settings->duid->parts() + $data;
		}
		return new ManagementResponse(200, ['data' => $data]);
	}
}
