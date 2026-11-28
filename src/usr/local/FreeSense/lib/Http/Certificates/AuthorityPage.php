<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Certificates;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Certificates\Authorities;
use FreeSense\System\Certificates\OpenSslOperations;
use FreeSense\System\Certificates\PkiSection;

/* Read operation of System > Certificates > Authorities: the list rows (no key material), the authorities that can sign, the choices. */
final readonly class AuthorityPage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$rows = (new Authorities(new OpenSslOperations()))->rows($document, time());
		return new ManagementResponse(200, ['data' => ['revision' => PkiSection::revision($document), 'rows' => $rows,
			'signers' => array_values(array_map(static fn(array $row): array => ['refid' => $row['refid'], 'descr' => $row['descr']],
				array_filter($rows, static fn(array $row): bool => $row['internal']))),
			'methods' => Authorities::METHODS, 'maxDays' => Authorities::MAX_DAYS, 'options' => CertificateFields::options()]]);
	}
}
