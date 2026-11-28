<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dns;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dns\ResolverStatus;
use FreeSense\Notifications\ConfigSection;

/* Read operation of Status > DNS Resolver: infrastructure cache entries, summary tiles and the query counters. */
final readonly class ResolverStatusPage implements PageReader {
	public const string PAGE = '/status/dns-resolver';

	public function __construct(private ?ResolverStatus $status = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$enabled = ConfigSection::find($document, 'unbound')->flag('enable');
		return new ManagementResponse(200, ['data' => ($this->status ?? ResolverStatus::standard())->read($enabled)]);
	}
}
