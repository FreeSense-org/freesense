<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Backup;

use DOMDocument;
use DOMElement;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\SettingsBundle;
use InvalidArgumentException;
use RuntimeException;

/**
 * The downloadable backup of the configuration: everything or one area, optionally with extra data and SSH host keys, and
 * optionally encrypted. A plain full backup without options is the stored configuration byte for byte. Extra files travel
 * in one `backupdata` element, which a restore removes again.
 */
final readonly class BackupBuilder {
	public const string DATA = 'backupdata';

	public function __construct(private BackupExtraData $data = new BackupExtraData()) {}

	/**
	 * @param array{nopackages?:bool,extra?:bool,ssh?:bool,passphrase?:?string} $options
	 * @return array{name:string,content:string}
	 */
	public function build(string $xml, ?BackupArea $area, array $options, int $time, ?int $iterations = null): array {
		$source = ConfigurationDocument::parse($xml);
		$host = self::hostName($source);
		$name = 'config-' . $host . '-' . gmdate('YmdHis', $time) . '.xml';
		$nopackages = $area === null && ($options['nopackages'] ?? false);
		$groups = [];
		if ($options['ssh'] ?? false) {
			$groups[] = 'ssh';
		}
		if ($options['extra'] ?? false) {
			$groups = [...$groups, ...($area === null ? ['dhcp', 'dhcp6', 'portal'] : array_filter([$area->extraData()]))];
		}
		if ($area !== null) {
			$name = $area->value . '-' . $name;
			$content = self::area($source, $area);
		} elseif ($nopackages) {
			$document = ConfigurationDocument::parse($xml);
			foreach (self::children($document->documentElement, ['installedpackages']) as $node) {
				$node->remove();
			}
			$content = (string)$document->saveXML();
		} else {
			$content = $xml;
		}
		$files = $this->data->collect($groups);
		if ($files !== []) {
			$content = self::embed($content, $files);
		}
		$passphrase = $options['passphrase'] ?? null;
		if ($passphrase !== null) {
			$content = SettingsBundle::seal($content, $passphrase, $host, gmdate('c', $time), ConfigurationDocument::FORMAT, $iterations);
		}
		return ['name' => $name, 'content' => $content];
	}

	/** The areas that have something to back up. @return list<BackupArea> */
	public static function presentAreas(DOMDocument $document): array {
		return array_values(array_filter(BackupArea::cases(),
			static fn(BackupArea $area): bool => self::children($document->documentElement, $area->sections()) !== []));
	}

	public static function hostName(DOMDocument $document): string {
		$path = new \DOMXPath($document);
		$name = trim((string)$path->evaluate('string(/freesense/system/hostname)')) ?: 'freesense';
		$domain = trim((string)$path->evaluate('string(/freesense/system/domain)'));
		return strtolower((string)preg_replace('/[^A-Za-z0-9.-]/', '-', substr($domain === '' ? $name : "$name.$domain", 0, 120)));
	}

	/** A document of the same format holding only the sections of one area, marked with the area. */
	private static function area(DOMDocument $source, BackupArea $area): string {
		$nodes = self::children($source->documentElement, $area->sections());
		if ($nodes === []) {
			throw new InvalidArgumentException('There is nothing to back up in this area.');
		}
		$document = new DOMDocument('1.0', 'UTF-8');
		$root = $document->appendChild($document->createElement('freesense'));
		$root->setAttribute('format', ConfigurationDocument::FORMAT);
		$root->setAttribute('area', $area->value);
		foreach ($nodes as $node) {
			$root->appendChild($document->importNode($node, true));
		}
		return (string)$document->saveXML();
	}

	/** @param array<string,string> $files */
	private static function embed(string $xml, array $files): string {
		$document = ConfigurationDocument::parse($xml);
		$data = $document->documentElement->appendChild($document->createElement(self::DATA));
		foreach ($files as $name => $contents) {
			$packed = gzencode($contents, 6);
			if ($packed === false) {
				throw new RuntimeException('Cannot compress the backup data.');
			}
			$file = $data->appendChild($document->createElement('file', base64_encode($packed)));
			$file->setAttribute('name', (string)$name);
		}
		return (string)$document->saveXML();
	}

	/** @param list<string> $names @return list<DOMElement> */
	public static function children(DOMElement $root, array $names): array {
		$found = [];
		foreach ($root->childNodes as $node) {
			if ($node instanceof DOMElement && $node->namespaceURI === null && in_array($node->tagName, $names, true)) {
				$found[] = $node;
			}
		}
		return $found;
	}
}
