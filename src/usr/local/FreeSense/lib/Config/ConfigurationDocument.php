<?php
declare(strict_types=1);

/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Parse documents admitted by the fresh-install configuration format. */
namespace FreeSense\Config;

use DOMDocument;
use InvalidArgumentException;

final class ConfigurationDocument
{
	public const string FORMAT = '2.0';

	public static function parse(string $xml): DOMDocument
	{
		// Configuration is UTF-8 XML without DTDs or external resources.
		if ($xml === '' || str_contains($xml, "\0") || !preg_match('//u', $xml)
			|| str_contains($xml, '<!DOCTYPE')) {
			throw new InvalidArgumentException('Invalid configuration document.');
		}
		$previous = libxml_use_internal_errors(true);
		try {
			$doc = new DOMDocument();
			if (!$doc->loadXML($xml, LIBXML_NONET) || $doc->doctype !== null) {
				throw new InvalidArgumentException('Malformed configuration XML.');
			}
			$root = $doc->documentElement;
			if ($root?->tagName !== 'freesense' || $root->namespaceURI !== null
				|| $root->getAttribute('format') !== self::FORMAT
				|| ($doc->encoding !== null && strcasecmp($doc->encoding, 'UTF-8') !== 0)) {
				throw new InvalidArgumentException('A fresh-install FreeSense 2.0 configuration is required.');
			}
			return $doc;
		} finally {
			libxml_clear_errors();
			libxml_use_internal_errors($previous);
		}
	}
}
