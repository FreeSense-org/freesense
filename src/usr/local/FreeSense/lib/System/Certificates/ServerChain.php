<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Certificates;

use DOMDocument;

/** A certificate of the manager as a TLS server presents it: the certificate, its issuing authorities and its private key. */
final readonly class ServerChain {
	private const int MAX_DEPTH = 8;

	/** @return array{crt:string,key:string}|null null when the entry is missing or has no certificate or private key */
	public static function find(DOMDocument $document, string $refid): ?array {
		$record = (new PkiSection($document, 'cert'))->find($refid);
		if ($record === null || PkiSection::pem($record, 'crt') === '' || PkiSection::pem($record, 'prv') === '') {
			return null;
		}
		$chain = str_replace("\r", '', PkiSection::pem($record, 'crt'));
		$authorities = new PkiSection($document, 'ca');
		$parent = (string)($record['caref'] ?? '');
		for ($depth = 0; $parent !== '' && $depth < self::MAX_DEPTH; $depth++) {
			$authority = $authorities->find($parent);
			if ($authority === null) {
				break;
			}
			$chain = rtrim($chain) . "\n" . str_replace("\r", '', PkiSection::pem($authority, 'crt'));
			$parent = (string)($authority['caref'] ?? '');
		}
		return ['crt' => $chain, 'key' => str_replace("\r", '', PkiSection::pem($record, 'prv'))];
	}

	/** Why a certificate cannot serve the web server, null when it can: it exists, has a key, is a leaf certificate and has not expired. */
	public static function problem(DOMDocument $document, string $refid, int $now): ?string {
		$chain = self::find($document, $refid);
		if ($chain === null) {
			return 'Choose a certificate that has a private key.';
		}
		try {
			return self::leafProblem($chain['crt'], $now);
		} catch (\InvalidArgumentException) {
			return 'The selected certificate cannot be read.';
		}
	}

	public static function leafProblem(string $pem, int $now): ?string {
		$info = X509Info::fromPem($pem);
		return match (true) {
			$info->isCa => 'An authority cannot be used as the web server certificate.',
			$info->expired($now) => 'The selected certificate has expired.',
			default => null,
		};
	}

	/** The certificate reference saved for the web server, `''` when the built-in certificate is used. */
	public static function webUiReference(DOMDocument $document): string {
		$ref = trim((string)(new \DOMXPath($document))->evaluate('string(/freesense/system/webgui/ssl-certref)'));
		return preg_match('/\A[a-f0-9]{13}\z/', $ref) === 1 ? $ref : '';
	}
}
