<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Nat;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** Store ordered mappings separately from the independent filter rules that approve traffic. */
final class OneToOneMappings {
	public const int MAX = 64;

	private static function section(DOMDocument $doc): ?DOMElement {
		$nodes = (new DOMXPath($doc))->query('/freesense/*[local-name()="one_to_one"]');
		if ($nodes->length > 1) throw new InvalidArgumentException('Expected one 1:1 mapping catalog.');
		return $nodes->item(0);
	}

	private static function rows(?DOMElement $section): array {
		$rows = [];
		foreach ($section === null ? [] : XmlFields::elements($section) as $entry) {
			if ($entry->tagName !== 'mapping' || count($rows) >= self::MAX) throw new InvalidArgumentException('Unexpected 1:1 mapping entry.');
			$row = [];
			foreach (XmlFields::elements($entry) as $field) {
				$key = $field->tagName;
				if (array_key_exists($key, $row)) throw new InvalidArgumentException('Repeated 1:1 mapping field.');
				$value = XmlFields::text($field);
				$row[$key] = $key !== 'enabled' ? $value : match ($value) {'true'=>true,'false'=>false,default=>null};
			}
			$rows[] = $row;
		}
		return self::normalize($rows);
	}

	public static function normalize(array $rows): array {
		if (!array_is_list($rows) || count($rows) > self::MAX) throw new InvalidField('mappings', 'Supply at most 64 ordered 1:1 mappings.');
		$saved = [];
		foreach ($rows as $row) {
			if (!is_array($row)) throw new InvalidField('mappings', 'Supply a list of mapping objects.');
			$item = OneToOneMapping::fromFields($row)->fields;
			if (isset($saved[$item['id']])) throw new InvalidField('id', 'Mapping IDs must be unique.');
			$saved[$item['id']] = $item;
		}
		return array_values($saved);
	}

	private static function snapshot(DOMDocument $doc, array $rows): array {
		$input = json_encode([StaticNatLinks::revisionInput($doc), $rows], JSON_THROW_ON_ERROR);
		return ['revision'=>hash('sha256', "freesense-one-to-one-v1\n" . $input), 'mappings'=>$rows];
	}

	public static function draft(DOMDocument $doc): array {
		return self::snapshot($doc, self::rows(self::section($doc)));
	}

	public static function applyRows(DOMDocument $doc, array $rows): ?OneToOnePolicy {
		$enabled = array_values(array_filter($rows, static fn(array $row): bool => $row['enabled']));
		return !$enabled ? null : OneToOnePolicy::fromInput(StaticNatLinks::fromDocument($doc)->input + ['entries'=>$enabled]);
	}

	public static function active(DOMDocument $doc): ?OneToOnePolicy {
		return self::applyRows($doc, self::rows(self::section($doc)));
	}

	public static function replace(DOMDocument $doc, string $revision, array $rows): array {
		if (!preg_match('/\A[a-f0-9]{64}\z/', $revision)) throw new InvalidField('revision', 'Supply the current 1:1 mapping revision.');
		$current = self::draft($doc);
		if ($current['revision'] !== $revision) throw new DomainException('The 1:1 mappings or interface assignments changed.');
		$rows = self::normalize($rows);
		$policy = self::applyRows($doc, $rows);
		if ($policy !== null) {
			foreach (\FreeSense\Network\VirtualIp\VirtualIps::choices($doc, null, 4) as $vip) {
				$policy->requireLocalAddress($policy->links->input[$vip['role'] . '_device'], $vip['address']);
			}
		}
		if ($current['mappings'] === $rows) return $current;
		$replacement = $doc->createElement('one_to_one');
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
