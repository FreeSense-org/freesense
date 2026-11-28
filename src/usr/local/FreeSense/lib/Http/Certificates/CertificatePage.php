<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Certificates;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Certificates\Authorities;
use FreeSense\System\Certificates\Certificates;
use FreeSense\System\Certificates\OpenSslOperations;
use FreeSense\System\Certificates\PkiSection;

/* Read operation of System > Certificates > Certificates: the rows (no key material), the signing authorities, pending requests, choices. */
final readonly class CertificatePage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$ssl = new OpenSslOperations();
		$authorities = (new Authorities($ssl))->rows($document, time());
		$rows = (new Certificates($ssl, new Authorities($ssl)))->rows($document, time());
		$pick = static fn(array $row): array => ['refid' => $row['refid'], 'descr' => $row['descr']];
		return new ManagementResponse(200, ['data' => ['revision' => PkiSection::revision($document), 'rows' => $rows,
			'signers' => array_values(array_map($pick, array_filter($authorities, static fn(array $row): bool => $row['internal']))),
			'pending' => array_values(array_map($pick, array_filter($rows, static fn(array $row): bool => $row['pending']))),
			'methods' => Certificates::METHODS, 'maxDays' => Certificates::MAX_DAYS, 'options' => CertificateFields::options()]]);
	}
}
