<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use DOMDocument;
use DOMElement;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

final class AccessLists {
	public const int MAX_LISTS = 64;
	public const int MAX_NETWORKS = 50;
	private const int TOTAL_NETWORKS = 512;
	public const array ACTIONS = [
		'allow'=>'Allow', 'deny'=>'Deny', 'refuse'=>'Refuse', 'allow_snoop'=>'Allow Snoop',
		'deny_non_local'=>'Deny Nonlocal', 'refuse_non_local'=>'Refuse Nonlocal',
	];

	public static function prefix(string $value): ?string {
		$ip = IpLiteral::parse($value);
		if ($ip === null || ($ip->prefix !== null && !$ip->isNetwork())) return null;
		$address = inet_ntop(inet_pton(explode('/', $value, 2)[0]));
		return $address . '/' . ($ip->prefix ?? ($ip->version() === 4 ? 32 : 128));
	}

	private static function text(mixed $value, int $max, string $field): string {
		if (!is_string($value) || strlen($value) > $max || !TextFormat::PrintableLine->accepts($value)) {
			throw new InvalidField($field, 'Enter a single line within the indicated length.');
		}
		return $value;
	}

	private static function row(array $data): array {
		$expected = ['id','name','action','description','networks'];
		if (array_diff(array_keys($data), $expected) || array_diff($expected,array_keys($data))) throw new InvalidArgumentException('Unexpected access list fields.');
		$id = $data['id'];
		if (!is_string($id) || !TextFormat::Identifier128->accepts($id)) throw new InvalidField('id','Select an existing access list.');
		$name = self::text($data['name'],80,'name');
		if (trim($name) === '') throw new InvalidField('name','Enter a name for this access list.');
		$action = $data['action'];
		if (!is_string($action) || !isset(self::ACTIONS[$action])) throw new InvalidField('action','Select a resolver access action.');
		$description = self::text($data['description'],256,'description');
		$input = $data['networks'];
		if (!is_array($input) || !array_is_list($input) || count($input) > self::MAX_NETWORKS) throw new InvalidField('networks','Use up to 50 networks per list.');
		$networks = [];
		foreach ($input as $entry) {
			if (!is_array($entry) || array_diff(array_keys($entry),['network','description']) || !is_string($entry['network'] ?? null)
				|| ($network = self::prefix($entry['network'])) === null) throw new InvalidField('networks','Enter an IPv4 or IPv6 host or aligned network.');
			$networks[] = ['network'=>$network,'description'=>self::text($entry['description'] ?? '',128,'networks')];
		}
		return compact('id','name','action','description','networks');
	}

	private static function xmlFields(DOMElement $node): array {
		$values = [];
		foreach (XmlFields::elements($node) as $child) {
			if (array_key_exists($child->tagName,$values)) throw new InvalidArgumentException('Repeated access list field.');
			$values[$child->tagName] = XmlFields::text($child);
		}
		return $values;
	}

	public static function fromXml(DOMElement $node): array {
		$data = ['networks'=>[]];
		foreach (XmlFields::elements($node) as $child) {
			if ($child->tagName === 'row') $data['networks'][] = self::xmlFields($child);
			elseif (array_key_exists($child->tagName,$data)) throw new InvalidArgumentException('Repeated resolver access list field.');
			else $data[$child->tagName] = XmlFields::text($child);
		}
		return self::row($data);
	}

	/** Reject ambiguous duplicate prefixes while retaining operator order and distinct nested prefixes. */
	public static function rules(array $rows): array {
		if (count($rows) > self::MAX_LISTS) throw new InvalidField('name','The resolver supports up to 64 access lists.');
		$rules = $ids = [];
		foreach ($rows as $row) {
			if (isset($ids[$row['id']])) throw new InvalidField('id','Access list identifiers must be distinct.');
			$ids[$row['id']] = true;
			foreach ($row['networks'] as $entry) {
				$prefix = $entry['network'];
				if (isset($rules[$prefix])) throw new InvalidField('networks','A saved access list already contains this exact network.');
				if (count($rules) >= self::TOTAL_NETWORKS) throw new InvalidField('networks','The resolver supports up to 512 individual networks.');
				$rules[$prefix] = $row['action'];
			}
		}
		return $rules;
	}

	public static function draft(DOMDocument $doc): array {
		$rows = ResolverSettings::fromDocument($doc)->accessLists;
		return ['revision'=>hash('sha256',json_encode($rows,JSON_THROW_ON_ERROR)), 'rows'=>$rows];
	}

	public static function change(DOMDocument $doc, string $revision, ?string $id, ?array $input): array {
		$draft = self::draft($doc);
		if (!hash_equals($draft['revision'],$revision)) throw new DomainException('The resolver access lists changed. Refresh before saving.');
		$rows = $draft['rows'];
		if ($id === null) {
			$id = bin2hex(random_bytes(16));
			$index = count($rows);
		} else {
			$index = array_search($id,array_column($rows,'id'),true);
			if ($index === false) throw new InvalidField('id','The selected access list no longer exists.');
		}
		if ($input === null) array_splice($rows,$index,1);
		else $rows[$index] = self::row(['id'=>$id] + $input);
		self::rules($rows);
		if ($rows !== $draft['rows']) {
			$section = ResolverSettings::section($doc) ?? $doc->documentElement->appendChild($doc->createElement('unbound'));
			foreach (XmlFields::elements($section) as $child) if ($child->tagName === 'acls') $child->remove();
			foreach ($rows as $row) {
				$list = $section->appendChild($doc->createElement('acls'));
				foreach (['id','name','action','description'] as $key) $list->appendChild($doc->createElement($key))->appendChild($doc->createTextNode($row[$key]));
				foreach ($row['networks'] as $entry) {
					$network = $list->appendChild($doc->createElement('row'));
					foreach ($entry as $key=>$value) $network->appendChild($doc->createElement($key))->appendChild($doc->createTextNode($value));
				}
			}
		}
		return ['revision'=>hash('sha256',json_encode($rows,JSON_THROW_ON_ERROR)), 'id'=>$id];
	}
}
