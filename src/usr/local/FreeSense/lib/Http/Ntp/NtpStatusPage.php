<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Ntp;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Ntp\NtpStatus;

/* Read operation of Status > NTP: peers, summary tiles and the GPS fix through ntpq. */
final readonly class NtpStatusPage implements PageReader {
	public const string PAGE = '/status/ntp';

	public function __construct(private ?NtpStatus $status = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		return new ManagementResponse(200, ['data' => ($this->status ?? new NtpStatus())->read($document)]);
	}
}
