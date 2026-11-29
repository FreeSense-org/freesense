<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Nat;

use Closure;
use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Dhcp\Dhcp6Interfaces;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** The ordered `npt` section. */
final class NptMappings {
	public const int MAX = 1024;

	private static function section(DOMDocument $doc): ?DOMElement {
		$nodes = (new DOMXPath($doc))->query('/freesense/*[local-name()="npt"]');
		if ($nodes->length > 1) throw new InvalidArgumentException('Expected one NPt catalog.');
		return $nodes->item(0);
	}

	private static function rows(?DOMElement $section): array {
		$rows = [];
		foreach ($section === null ? [] : XmlFields::elements($section) as $entry) {
			if ($entry->tagName !== 'mapping' || count($rows) >= self::MAX) throw new InvalidArgumentException('Unexpected NPt entry.');
			$row = [];
			foreach (XmlFields::elements($entry) as $field) {
				$key = $field->tagName;
				if (array_key_exists($key, $row)) throw new InvalidArgumentException('Repeated NPt field.');
				$value = XmlFields::text($field);
				$row[$key] = !in_array($key, ['enabled', 'no_sync'], true) ? $value : match ($value) {'true'=>true,'false'=>false,default=>null};
			}
			$rows[] = $row;
		}
		return self::normalize($rows);
	}

	public static function normalize(array $rows): array {
		if (!array_is_list($rows) || count($rows) > self::MAX) throw new InvalidField('mappings', 'Supply at most ' . self::MAX . ' ordered NPt mappings.');
		$saved = [];
		foreach ($rows as $row) {
			if (!is_array($row)) throw new InvalidField('mappings', 'Supply a list of mapping objects.');
			$item = NptMapping::fromFields($row)->fields;
			if (isset($saved[$item['id']])) throw new InvalidField('id', 'Mapping IDs must be unique.');
			$saved[$item['id']] = $item;
		}
		return array_values($saved);
	}

	private static function snapshot(DOMDocument $doc, array $rows): array {
		$input = [StaticNatLinks::revisionInput($doc), $rows];
		return ['revision'=>hash('sha256', "freesense-npt-v1\n" . json_encode($input, JSON_THROW_ON_ERROR)), 'mappings'=>$rows];
	}

	public static function draft(DOMDocument $doc): array {
		return self::snapshot($doc, self::rows(self::section($doc)));
	}

	/** The external prefix must not cover the interface's own static address (1.2). */
	private static function requireDistinct(DOMDocument $doc, array $row): void {
		$binding = InterfaceBinding::forRole($doc, $row['interface'] ?? 'wan');
		$own = IpLiteral::parse((string)$binding->field('ipaddrv6'));
		if ($own?->version() === 6 && !str_starts_with($row['external'], 'track:') && IpLiteral::parse($row['external'])->overlaps($own)) {
			throw new InvalidField('external', 'The specified destination address and interface IPv6 address cannot overlap.');
		}
	}

	/** The /64 a tracking interface currently holds, or null before the delegation arrives. */
	private static function delegated(DOMDocument $doc, string $role): ?string {
		$prefix = Dhcp6Interfaces::live($doc, (new SnapshotCollector())->collect(), $role);
		if ($prefix === null) {
			return null;
		}
		$packed = inet_pton($prefix->address);
		return inet_ntop(substr($packed, 0, 8) . str_repeat("\0", 8)) . '/64';
	}

	/**
	 * The enabled mappings with delegated prefixes resolved. A mapping whose delegation has not arrived (or has another size)
	 * is left out until the next apply.
	 * @param ?Closure(DOMDocument,string):?string $observe
	 */
	public static function active(DOMDocument $doc, ?Closure $observe = null): ?NptPolicy {
		$entries = $devices = [];
		foreach (self::rows(self::section($doc)) as $row) {
			if (!$row['enabled']) {
				continue;
			}
			$tracks = NptMapping::fromFields($row)->tracks();
			if ($tracks !== null) {
				$prefix = ($observe ?? self::delegated(...))($doc, $tracks);
				if ($prefix === null || IpLiteral::parse($prefix)?->prefix !== IpLiteral::parse($row['internal'])->prefix) {
					continue;
				}
				$row = NptMapping::fromFields(['external' => $prefix] + $row)->fields;
			}
			$role = $row['interface'] ?? 'wan';
			$devices[$role] = InterfaceBinding::forRole($doc, $role)->device;
			$entries[] = $row;
		}
		ksort($devices, SORT_STRING);
		return $entries === [] ? null : NptPolicy::fromInput(['devices' => $devices, 'entries' => $entries]);
	}

	public static function replace(DOMDocument $doc, string $revision, array $rows): array {
		if (!preg_match('/\A[a-f0-9]{64}\z/', $revision)) throw new InvalidField('revision', 'Supply the current NPt revision.');
		$current = self::draft($doc);
		if ($current['revision'] !== $revision) throw new DomainException('The NPt mappings or interface assignments changed.');
		$rows = self::normalize($rows);
		foreach ($rows as $row) {
			if (!$row['enabled']) continue;
			try {
				self::requireDistinct($doc, $row);
				$tracks = NptMapping::fromFields($row)->tracks();
				if ($tracks !== null) InterfaceBinding::forRole($doc, $tracks);
			} catch (InvalidArgumentException $error) {
				throw $error instanceof InvalidField ? $error : new InvalidField('interface', 'A mapping names an interface that is not assigned.');
			}
		}
		if ($current['mappings'] === $rows) return $current;
		$replacement = $doc->createElement('npt');
		foreach ($rows as $row) {
			$entry = $replacement->appendChild($doc->createElement('mapping'));
			foreach ($row as $key => $value) {
				$text = is_bool($value) ? ($value ? 'true' : 'false') : $value;
				$entry->appendChild($doc->createElement($key))->appendChild($doc->createTextNode($text));
			}
		}
		$section = self::section($doc);
		if ($section === null) $doc->documentElement->appendChild($replacement);
		else $section->parentNode->replaceChild($replacement, $section);
		return self::snapshot($doc, $rows);
	}
}
