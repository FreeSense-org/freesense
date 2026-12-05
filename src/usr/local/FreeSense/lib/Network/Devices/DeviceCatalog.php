<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Devices;

use DOMDocument;
use DOMElement;
use DOMXPath;
use InvalidArgumentException;

/** The configuration entries of the device kinds, and every question about the devices they provide. */
final class DeviceCatalog {
	public const int MAX_ENTRIES = 4096;

	/** @return array<string,DeviceKind> in dependency order for the lists and the importer */
	public static function kinds(): array {
		$kinds = [];
		// LAGGs come first (VLANs sit on them), bridges after the devices they can hold.
		foreach ([new LaggKind(), new WirelessKind(), new VlanKind(), new QinqKind(), new GifKind(), new GreKind(), new VxlanKind(), new BridgeKind()] as $kind) {
			$kinds[$kind->key()] = $kind;
		}
		return $kinds;
	}

	public static function kind(string $key): DeviceKind {
		return self::kinds()[$key] ?? throw new InvalidArgumentException('Unknown device kind.');
	}

	/** @return list<DOMElement> */
	private static function elements(DOMDocument $doc, DeviceKind $kind): array {
		[$section, $entry] = $kind->path();
		$nodes = [];
		foreach ((new DOMXPath($doc))->query("/freesense/$section/$entry") as $node) {
			// 1.2 writes an empty list as an empty element.
			if ($node instanceof DOMElement && $node->childElementCount > 0) {
				$nodes[] = $node;
			}
		}
		if (count($nodes) > self::MAX_ENTRIES) {
			throw new InvalidArgumentException('Too many device entries.');
		}
		return $nodes;
	}

	/** @return list<array<string,string>> */
	public static function records(DOMDocument $doc, DeviceKind $kind): array {
		return array_map(self::fields(...), self::elements($doc, $kind));
	}

	/** @return array<string,string> */
	public static function fields(DOMElement $element): array {
		$record = [];
		foreach ($element->childNodes as $node) {
			if ($node instanceof DOMElement && $node->childElementCount === 0) {
				$record[$node->tagName] = trim($node->textContent);
			}
		}
		return $record;
	}

	/** Replace, add (index null) or delete (record null) one entry; every other element stays as saved. */
	public static function put(DOMDocument $doc, DeviceKind $kind, ?int $index, ?array $record): void {
		[$section, $entry] = $kind->path();
		$old = $index === null ? null : (self::elements($doc, $kind)[$index] ?? throw new InvalidArgumentException('The entry is gone.'));
		if ($record === null) {
			$old?->parentNode->removeChild($old);
			return;
		}
		$node = $doc->createElement($entry);
		foreach ($record as $name => $value) {
			$node->appendChild($doc->createElement($name))->appendChild($doc->createTextNode((string)$value));
		}
		if ($old !== null) {
			$old->parentNode->replaceChild($node, $old);
			return;
		}
		$parent = (new DOMXPath($doc))->query("/freesense/$section")->item(0)
			?? $doc->documentElement->appendChild($doc->createElement($section));
		$parent->appendChild($node);
	}

	/** A change to any device entry or assignment invalidates an open editor. */
	public static function revision(DOMDocument $doc): string {
		$state = [];
		foreach (self::kinds() as $key => $kind) {
			$state[$key] = self::records($doc, $kind);
		}
		foreach ((new DOMXPath($doc))->query('/freesense/interfaces/*/*[self::if or self::device or self::enable]') as $node) {
			$state['interfaces'][] = [$node->parentNode->nodeName, $node->nodeName, $node->textContent];
		}
		return hash('sha256', "freesense-devices-v1\n" . json_encode($state, JSON_THROW_ON_ERROR));
	}

	/** @return array<string,string> every configured device => its label, as the assignment port list shows it */
	public static function configured(DOMDocument $doc): array {
		$devices = [];
		foreach (self::kinds() as $kind) {
			foreach (self::records($doc, $kind) as $record) {
				foreach ($kind->names($record) as $name) {
					$devices[$name] = $kind->label($name, $record);
				}
			}
		}
		return $devices;
	}

	/** @return list<string> ports that are members of a link aggregation and so cannot be assigned or carry VLANs */
	public static function members(DOMDocument $doc): array {
		$members = [];
		foreach ((new DOMXPath($doc))->query('/freesense/laggs/lagg/members') as $node) {
			array_push($members, ...array_values(array_filter(array_map('trim', explode(',', $node->textContent)))));
		}
		return $members;
	}

	/**
	 * Why a device cannot be removed: its assignment, devices built on it and PPP links.
	 * @param list<string> $own devices of the same record, which go together
	 * @return list<string>
	 */
	public static function usage(DOMDocument $doc, string $device, array $own = []): array {
		$uses = [];
		$path = new DOMXPath($doc);
		foreach ($path->query('/freesense/interfaces/*/*[self::if or self::device]') as $node) {
			if (trim($node->textContent) === $device) {
				$role = $node->parentNode->nodeName;
				$descr = trim($path->evaluate('string(descr)', $node->parentNode));
				$uses[] = 'interface ' . ($descr !== '' ? $descr : strtoupper($role));
			}
		}
		foreach (self::kinds() as $kind) {
			foreach (self::records($doc, $kind) as $record) {
				$names = $kind->names($record);
				if (array_intersect($names, [$device, ...$own]) === [] && in_array($device, $kind->parents($record, $doc), true)) {
					$uses[] = $kind->label($names[0] ?? '', $record);
				}
			}
		}
		foreach ($path->query('/freesense/ppps/ppp/ports') as $ports) {
			if (in_array($device, array_map('trim', explode(',', $ports->textContent)), true)) {
				$uses[] = 'a PPP link';
			}
		}
		return array_values(array_unique($uses));
	}

	/**
	 * The units of every record, in configuration order. DeviceService orders them by their needs.
	 * @return array<string,DeviceUnit>
	 */
	public static function units(DOMDocument $doc, array $observed): array {
		$units = [];
		foreach (self::kinds() as $kind) {
			foreach (self::records($doc, $kind) as $record) {
				foreach ($kind->units($record, $doc, $observed) as $unit) {
					$units[$unit->name] = $unit;
				}
			}
		}
		return $units;
	}
}
