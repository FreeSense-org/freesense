<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Wireless;

use DOMDocument;
use DOMElement;
use DOMXPath;

/** The regulatory domains and countries of FreeBSD's /etc/regdomain.xml, for the Regulatory Settings of a wireless interface. */
final class RegulatoryCatalog {
	public const string FILE = '/etc/regdomain.xml';
	private const int LIMIT = 4194304;

	/**
	 * @return array{domains:array<string,string>,countries:array<string,array{name:string,domain:string}>}|null null when the file is
	 *   missing or is not a regulatory database
	 */
	public static function read(string $file = self::FILE): ?array {
		if (!is_file($file) || is_link($file) || filesize($file) > self::LIMIT) {
			return null;
		}
		$xml = file_get_contents($file, length: self::LIMIT);
		return $xml === false ? null : self::parse($xml);
	}

	/** @return array{domains:array<string,string>,countries:array<string,array{name:string,domain:string}>}|null */
	public static function parse(string $xml): ?array {
		if ($xml === '' || strlen($xml) > self::LIMIT || str_contains($xml, '<!DOCTYPE') || str_contains($xml, '<!ENTITY')) {
			return null;
		}
		$previous = libxml_use_internal_errors(true);
		try {
			$doc = new DOMDocument();
			if (!$doc->loadXML($xml, LIBXML_NONET) || $doc->documentElement?->tagName !== 'regulatory-data') {
				return null;
			}
		} finally {
			libxml_clear_errors();
			libxml_use_internal_errors($previous);
		}
		$path = new DOMXPath($doc);
		$domains = [];
		foreach ($path->query('//regulatory-domains/rd[@id]') as $node) {
			if ($node instanceof DOMElement && preg_match('/\A[A-Za-z0-9_-]{1,32}\z/', $node->getAttribute('id')) === 1) {
				$name = trim($path->evaluate('string(name)', $node));
				$domains[$node->getAttribute('id')] = $name === '' ? $node->getAttribute('id') : $name;
			}
		}
		$countries = [];
		foreach ($path->query('//country-codes/country[@id]') as $node) {
			if ($node instanceof DOMElement && preg_match('/\A[A-Z0-9]{2,8}\z/', $node->getAttribute('id')) === 1) {
				$name = trim($path->evaluate('string(name)', $node));
				$countries[$node->getAttribute('id')] = ['name' => $name === '' ? $node->getAttribute('id') : $name,
					'domain' => trim($path->evaluate('string(rd/@ref)', $node))];
			}
		}
		return $domains === [] && $countries === [] ? null : ['domains' => $domains, 'countries' => $countries];
	}
}
