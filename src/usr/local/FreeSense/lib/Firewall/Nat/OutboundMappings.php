<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Nat;

use FreeSense\Firewall\Aliases\AddressAliases;
use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\Aliases\AliasGraph;
use FreeSense\Firewall\Aliases\PortAliasBindings;
use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** The saved mode and editable WAN mappings share a revision and one configuration lock. */
final class OutboundMappings {
	public const int MAX = 64;
	public const int MAX_CLAUSES = 4096;

	private static function read(DOMDocument $doc): array {
		$nat = (new DOMXPath($doc))->query('/freesense/*[local-name()="nat"]');
		if (!$nat->length) {
			return ['disabled', [], null];
		}
		$children = XmlFields::elements($nat->item(0));
		if ($nat->length !== 1 || count($children) !== 1 || $children[0]->tagName !== 'outbound') {
			throw new InvalidArgumentException('Expected one outbound NAT section.');
		}
		$mode = null;
		$rows = [];
		foreach (XmlFields::elements($children[0]) as $field) {
			if ($field->tagName === 'mode' && $mode === null) {
				$mode = XmlFields::text($field);
				continue;
			}
			if ($field->tagName !== 'mapping' || count($rows) >= self::MAX) {
				throw new InvalidArgumentException('Unexpected or excessive outbound NAT fields.');
			}
			$row = [];
			foreach (XmlFields::elements($field) as $item) {
				$key = $item->tagName;
				if (array_key_exists($key, $row)) {
					throw new InvalidArgumentException('Duplicate outbound mapping field.');
				}
				$value = XmlFields::text($item);
				$row[$key] = match ($key) {
					'enabled', 'static_port' => match ($value) {'true' => true, 'false' => false, default => null},
					'source_port', 'source_port_end', 'destination_port', 'destination_port_end' =>
						preg_match('/\A[1-9][0-9]{0,4}\z/', $value) ? (int)$value : null,
					default => $value,
				};
			}
			$rows[] = $row;
		}
		if (!in_array($mode, OutboundNat::MODES, true)) {
			throw new InvalidField('mode', 'Choose an outbound NAT mode.');
		}
		return [$mode, self::normalize($rows), $children[0]];
	}

	public static function normalize(array $rows): array {
		if (!array_is_list($rows) || count($rows) > self::MAX) {
			throw new InvalidField('mappings', 'Supply at most 64 ordered outbound mappings.');
		}
		$byId = [];
		foreach ($rows as $row) {
			if (!is_array($row)) {
				throw new InvalidField('mappings', 'Each mapping must be an object.');
			}
			$fields = OutboundMapping::fromFields($row)->fields;
			if (isset($byId[$fields['id']])) {
				throw new InvalidField('id', 'Mapping IDs must be unique.');
			}
			$byId[$fields['id']] = $fields;
		}
		return array_values($byId);
	}

	public static function aliases(DOMDocument $doc, array $rows, ?AliasCatalog $edited = null, ?AliasGraph $graph = null): array {
		$addresses = $ports = [];
		if (AliasGraph::references($rows)) {
			$addresses = $edited === AliasCatalog::Addresses ? $graph->forRules($rows) : AliasCatalog::Addresses->forRules($doc, $rows);
			foreach ($addresses as $name => $members) {
				if (!array_any($members, static fn(string $member): bool => IpLiteral::ipv4HostOrNetwork($member) !== null || AddressAliases::hostname($member) !== null)) {
					throw new InvalidField('mappings', "Outbound IPv4 mappings require an IPv4 member in $name.");
				}
			}
		}
		if (PortAliasBindings::required($rows)) {
			$ports = $edited === AliasCatalog::Ports ? PortAliasBindings::resolve($graph, $rows) : AliasCatalog::Ports->forRules($doc, $rows);
		}
		self::requireClauseLimit($rows, $ports);
		return array_filter(['addresses'=>$addresses, 'ports'=>$ports]);
	}

	/** Bound both sides of each transport match before a catalog edit can invalidate an inactive mode. */
	public static function requireClauseLimit(array $rows, array $ports): void {
		$count = 0;
		foreach ($rows as $row) {
			if (!$row['enabled']) {
				continue;
			}
			foreach (OutboundMapping::protocols($row['protocol']) as $protocol) {
				$source = $row['source_port_alias'] ?? null;
				$destination = $row['destination_port_alias'] ?? null;
				$count += ($source === null ? 1 : count($ports[$source][$protocol]))
					* ($destination === null ? 1 : count($ports[$destination][$protocol]));
				if ($count > self::MAX_CLAUSES) {
					throw new InvalidField('mappings', 'Outbound mappings exceed 4096 native translation clauses.');
				}
			}
		}
	}

	public static function checkCatalog(DOMDocument $doc, AliasCatalog $edited, AliasGraph $graph): void {
		[, $rows] = self::read($doc);
		if ($rows) {
			self::aliases($doc, $rows, $edited, $graph);
		}
	}

	private static function snapshot(DOMDocument $doc, string $mode, array $rows): array {
		$revision = OutboundNat::revision($mode);
		if ($rows) {
			$tables = self::aliases($doc, $rows);
			$bindings = InterfaceBinding::selectableBindings($doc);
			$lan = $bindings['lan'] ?? null;
			$links = [$lan?->device, $lan?->field('ipaddr'), $lan?->field('subnet'), ($bindings['wan'] ?? null)?->device];
			$revision = hash('sha256', $revision . "\n" . json_encode([$rows, $tables['addresses'] ?? [], $tables['ports'] ?? [], $links], JSON_THROW_ON_ERROR));
		}
		return ['revision' => $revision, 'mode' => $mode, 'mappings' => $rows];
	}

	public static function draft(DOMDocument $doc): array {
		[$mode, $rows] = self::read($doc);
		return self::snapshot($doc, $mode, $rows);
	}

	public static function save(DOMDocument $doc, string $expected, string $mode, array $rows): array {
		if (preg_match('/\A[0-9a-f]{64}\z/', $expected) !== 1) {
			throw new InvalidField('revision', 'Supply the current outbound NAT revision.');
		}
		if (!in_array($mode, OutboundNat::MODES, true)) {
			throw new InvalidField('mode', 'Choose an outbound NAT mode.');
		}
		[$previous, $saved, $section] = self::read($doc);
		$current = self::snapshot($doc, $previous, $saved);
		if ($expected !== $current['revision']) {
			throw new DomainException('Outbound NAT changed. Refresh the mappings before saving.');
		}
		$rows = self::normalize($rows);
		$updated = self::snapshot($doc, $mode, $rows);
		if ($mode !== 'disabled') {
			OutboundNat::plan($doc, $mode, InterfaceBinding::forRole($doc, 'lan'), $rows);
		}
		if ($updated === $current) {
			return $updated;
		}
		$replacement = $doc->createElement('outbound');
		$replacement->appendChild($doc->createElement('mode', $mode));
		foreach ($rows as $row) {
			$entry = $replacement->appendChild($doc->createElement('mapping'));
			foreach ($row as $key => $value) {
				$text = is_bool($value) ? ($value ? 'true' : 'false') : (string)$value;
				$entry->appendChild($doc->createElement($key))->appendChild($doc->createTextNode($text));
			}
		}
		if ($section instanceof DOMElement) {
			$section->parentNode->replaceChild($replacement, $section);
		} else {
			$doc->documentElement->appendChild($doc->createElement('nat'))->appendChild($replacement);
		}
		return $updated;
	}
}
