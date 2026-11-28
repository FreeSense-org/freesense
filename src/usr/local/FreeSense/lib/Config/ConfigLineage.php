<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Config;

/*
 * Which product wrote a configuration file, read from the root element and its version, without trusting anything else in the
 * file. The installer and the console use it to say what a found or inserted file is before offering to use it.
 */
final class ConfigLineage {
	public const string FREESENSE = 'FreeSense';
	public const string PFSENSE = 'pfSense';
	public const string OPNSENSE = 'OPNsense';

	/** @return array{product: string, version: string, usable: bool, note: string} */
	public static function detect(string $xml): array {
		$unknown = ['product' => 'unknown', 'version' => '', 'usable' => false, 'note' => 'This is not a firewall configuration FreeSense knows.'];
		if ($xml === '' || strlen($xml) > 16 * 1024 * 1024 || str_contains($xml, "\0") || str_contains($xml, '<!DOCTYPE') || !preg_match('//u', $xml)) {
			return $unknown;
		}
		$previous = libxml_use_internal_errors(true);
		try {
			$doc = new \DOMDocument();
			if (!$doc->loadXML($xml, LIBXML_NONET) || $doc->doctype !== null || $doc->documentElement === null) {
				return $unknown;
			}
			$root = $doc->documentElement;
			$version = '';
			foreach ($root->childNodes as $child) {
				if ($child instanceof \DOMElement && $child->tagName === 'version') {
					$version = preg_match('/\A[0-9.]{1,12}\z/D', trim($child->textContent)) === 1 ? trim($child->textContent) : '';
					break;
				}
			}
			return match ($root->tagName) {
				'freesense' => $root->getAttribute('format') === ConfigurationDocument::FORMAT
					? ['product' => self::FREESENSE, 'version' => ConfigurationDocument::FORMAT, 'usable' => true, 'note' => 'A FreeSense 2.0 configuration.']
					: ['product' => self::FREESENSE, 'version' => $version, 'usable' => true,
						'note' => 'A Development 1.2 FreeSense configuration. It is converted; sections 2.0 does not read are listed.'],
				'pfsense' => ['product' => self::PFSENSE, 'version' => $version, 'usable' => true,
					'note' => 'A pfSense configuration. Only the sections FreeSense 2.0 reads are taken over; everything else is listed as not imported.'],
				'opnsense' => ['product' => self::OPNSENSE, 'version' => $version, 'usable' => false,
					'note' => 'An OPNsense configuration. Its layout differs from FreeSense, so it cannot be imported yet.'],
				default => $unknown,
			};
		} finally {
			libxml_clear_errors();
			libxml_use_internal_errors($previous);
		}
	}
}
