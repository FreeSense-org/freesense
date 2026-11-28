<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Certificates;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Certificates\CrlBuilder;
use FreeSense\System\Certificates\PkiSection;
use FreeSense\System\Certificates\Revocations;

/* Read operation of System > Certificates > Revocation: every authority with its lists and the certificates that can still be revoked. */
final readonly class CrlPage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$reasons = [];
		foreach (CrlBuilder::REASONS as $value => $label) {
			$reasons[] = ['value' => (string)$value, 'label' => $label];
		}
		return new ManagementResponse(200, ['data' => ['revision' => PkiSection::revision($document), 'rows' => (new Revocations(new CrlBuilder()))->rows($document),
			'reasons' => $reasons, 'methods' => Revocations::METHODS, 'maxDays' => Revocations::MAX_DAYS]]);
	}
}
