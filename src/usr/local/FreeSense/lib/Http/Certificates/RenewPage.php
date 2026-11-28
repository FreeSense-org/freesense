<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Certificates;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Certificates\Authorities;
use FreeSense\System\Certificates\Certificates;
use FreeSense\System\Certificates\OpenSslOperations;
use FreeSense\System\Certificates\PkiSection;
use FreeSense\System\Certificates\Renewal;

/* Read operation of System > Certificates > Renew: everything that can be renewed, and the review of one entry at `/ca/{id}` or `/cert/{id}`. */
final readonly class RenewPage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$ssl = new OpenSslOperations();
		$authorities = new Authorities($ssl);
		if ($path !== RenewForm::PATH) {
			try {
				return new ManagementResponse(200, ['data' => ['revision' => PkiSection::revision($document)]
					+ (new Renewal($ssl, $authorities))->plan($document, basename(dirname($path)), basename($path))]);
			} catch (DomainException $error) {
				return ManagementResponse::error(404, 'not_found', $error->getMessage());
			}
		}
		$items = [];
		foreach ([['ca', $authorities->rows($document, time())], ['cert', (new Certificates($ssl, $authorities))->rows($document, time())]] as [$type, $rows]) {
			foreach ($rows as $row) {
				$items[] = ['type' => $type, 'refid' => $row['refid'], 'descr' => $row['descr'], 'issuer' => $row['issuer'], 'validUntil' => $row['validUntil'],
					'expired' => $row['expired'], 'renewable' => $row['validUntil'] !== null && ($type === 'ca' ? $row['internal'] : $row['hasKey'])];
			}
		}
		usort($items, static fn(array $a, array $b): int => ($a['validUntil'] ?? PHP_INT_MAX) <=> ($b['validUntil'] ?? PHP_INT_MAX));
		return new ManagementResponse(200, ['data' => ['revision' => PkiSection::revision($document), 'rows' => $items, 'maxDays' => Renewal::SECURE_DAYS]]);
	}
}
