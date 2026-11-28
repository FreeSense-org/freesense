<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Servers;

use DOMDocument;
use DOMXPath;
use FreeSense\Config\XmlFields;
use InvalidArgumentException;

/** The pinned `<ca>` elements of the configuration (refid, descr, crt as base64 PEM), read without changing them. */
final readonly class ConfiguredCaRefids implements CaRefids {
	public function choices(DOMDocument $document): array {
		$choices = [];
		foreach ((new DOMXPath($document))->query('/freesense/ca') as $ca) {
			try {
				$refid = XmlFields::optionalText($ca, 'refid') ?? '';
				if (preg_match('/\A[A-Za-z0-9]{1,32}\z/', $refid) === 1) $choices[$refid] = XmlFields::optionalText($ca, 'descr') ?? $refid;
			} catch (InvalidArgumentException) {
			}
		}
		return $choices;
	}

	public function has(DOMDocument $document, string $refid): bool {
		return isset($this->choices($document)[$refid]);
	}

	public function pem(DOMDocument $document, string $refid): ?string {
		foreach ((new DOMXPath($document))->query('/freesense/ca') as $ca) {
			try {
				if (XmlFields::optionalText($ca, 'refid') !== $refid) continue;
				$stored = trim(XmlFields::optionalText($ca, 'crt') ?? '');
			} catch (InvalidArgumentException) {
				return null;
			}
			$decoded = base64_decode($stored, true);
			return $decoded !== false && str_contains($decoded, '-----BEGIN CERTIFICATE-----') ? $decoded : null;
		}
		return null;
	}
}
