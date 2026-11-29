<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

use DOMDocument;
use DOMElement;
use DOMXPath;
use InvalidArgumentException;

/**
 * Certificates that synchronized settings name (resolver SSL/TLS, captive portal HTTPS, IPsec) while the whole certificate
 * section is not selected. The receiver adds or updates them by reference; nothing there is removed.
 */
final readonly class ReferencedCertificates {
	/** switch => the root element whose references it carries */
	private const array OWNERS = ['synchronizednsforwarder' => 'unbound', 'synchronizecaptiveportal' => 'captiveportal', 'synchronizeipsec' => 'ipsec'];
	private const array REFERENCES = ['certref' => 'cert', 'sslcertref' => 'cert', 'caref' => 'ca'];
	public const array TAGS = ['ca', 'cert'];

	/**
	 * @param list<string> $flags the switches that are sent
	 * @return list<string> the XML text of each referenced certificate and its authorities
	 */
	public static function collect(DOMDocument $document, array $flags): array {
		if (in_array('synchronizecerts', $flags, true)) {
			return [];
		}
		$path = new DOMXPath($document);
		$wanted = [];
		foreach (self::OWNERS as $flag => $root) {
			foreach (in_array($flag, $flags, true) ? self::REFERENCES : [] as $name => $tag) {
				foreach ($path->query("/*/$root//$name") as $reference) {
					$wanted[] = [$tag, trim($reference->textContent)];
				}
			}
		}
		$found = [];
		while ($wanted !== []) {
			[$tag, $refid] = array_shift($wanted);
			$record = $refid === '' || isset($found["$tag:$refid"]) ? null : self::find($path, $tag, $refid);
			if ($record === null) {
				continue;
			}
			$found["$tag:$refid"] = (string)$document->saveXML($record);
			$authority = $path->query('caref', $record)->item(0);
			if ($authority !== null) {
				$wanted[] = ['ca', trim($authority->textContent)];
			}
		}
		return array_values($found);
	}

	/** Add or replace one certificate or authority by its reference. */
	public static function put(DOMDocument $target, DOMElement $record): void {
		$refid = (new DOMXPath($record->ownerDocument))->query('refid', $record)->item(0)?->textContent ?? '';
		if ($refid === '') {
			throw new InvalidArgumentException('A certificate without a reference is not accepted.');
		}
		$copy = $target->importNode($record, true);
		$own = self::find(new DOMXPath($target), $record->tagName, $refid);
		$own === null ? $target->documentElement->appendChild($copy) : $own->parentNode->replaceChild($copy, $own);
	}

	private static function find(DOMXPath $path, string $tag, string $refid): ?DOMElement {
		foreach ($path->query("/*/$tag") as $record) {
			if ($record instanceof DOMElement && $path->query('refid', $record)->item(0)?->textContent === $refid) {
				return $record;
			}
		}
		return null;
	}
}
