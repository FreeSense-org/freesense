<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

use DOMDocument;
use DOMElement;
use DOMXPath;

/**
 * Read access to the stored `ca`, `cert` and `crl` sections for the IPsec writer: a record by reference, the issuing chain
 * (ca_chain_array()) and the OpenSSL subject hash that names a CA file in the swanctl x509ca directory.
 */
final class Pki {
	/** @return array<string,string>|null */
	public static function record(DOMDocument $document, string $section, string $refid): ?array {
		if ($refid === '') {
			return null;
		}
		foreach (self::all($document, $section) as $record) {
			if (($record['refid'] ?? '') === $refid) {
				return $record;
			}
		}
		return null;
	}

	/** @return list<array<string,string>> */
	public static function all(DOMDocument $document, string $section): array {
		$records = [];
		foreach ((new DOMXPath($document))->query('/*/' . $section) ?: [] as $node) {
			if (!$node instanceof DOMElement) {
				continue;
			}
			$fields = [];
			foreach ($node->childNodes as $child) {
				if ($child instanceof DOMElement && !isset($fields[$child->tagName])) {
					$fields[$child->tagName] = trim($child->textContent);
				}
			}
			$records[] = $fields;
		}
		return $records;
	}

	/** The authorities above a certificate or authority, nearest first, keyed by refid. @param array<string,string> $record @return array<string,array<string,string>> */
	public static function chain(DOMDocument $document, array $record): array {
		$chain = [];
		$caref = $record['caref'] ?? '';
		while ($caref !== '' && !isset($chain[$caref])) {
			$ca = self::record($document, 'ca', $caref);
			if ($ca === null) {
				break;
			}
			$chain[$caref] = $ca;
			$caref = $ca['caref'] ?? '';
		}
		return $chain;
	}

	/** The subject hash of a base64-encoded PEM certificate, or null when it does not parse. */
	public static function hash(string $base64): ?string {
		$pem = base64_decode($base64, true);
		if ($pem === false || $pem === '') {
			return null;
		}
		$info = @openssl_x509_parse($pem);
		return is_array($info) && is_string($info['hash'] ?? null) && preg_match('/\A[0-9a-f]{8}\z/', $info['hash']) === 1 ? $info['hash'] : null;
	}
}
