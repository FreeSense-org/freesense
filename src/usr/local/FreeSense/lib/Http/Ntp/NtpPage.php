<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Ntp;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Ntp\NtpService;

/* Read operation of the four Services > NTP tabs: saved values, the edit revision, serial ports and the service state. No key. */
final readonly class NtpPage implements PageReader {
	public function __construct(private ?NtpService $service = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		return new ManagementResponse(200, ['data' => NtpForm::view($document, $this->service)]);
	}
}
