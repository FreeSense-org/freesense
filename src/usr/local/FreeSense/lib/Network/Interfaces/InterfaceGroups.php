<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** Interface groups in a single revisioned System configuration transaction. */
final class InterfaceGroups {
	private static function section(DOMDocument $doc): ?DOMElement {
		$nodes = (new DOMXPath($doc))->query('/freesense/*[local-name()="interface_groups"]');
		if ($nodes->length > 1 || $nodes->item(0)?->namespaceURI !== null) {
			throw new InvalidArgumentException('Ambiguous interface group catalog.');
		}
		return $nodes->item(0);
	}

	/** @return array<string,InterfaceGroup> Ordered groups indexed by immutable ID. */
	public static function catalog(DOMDocument $doc): array {
		$section = self::section($doc);
		$groups = $names = [];
		foreach ($section === null ? [] : XmlFields::elements($section) as $entry) {
			$fields = [];
			$members = [];
			if ($entry->tagName !== 'group') {
				throw new InvalidArgumentException('Unexpected interface group record.');
			}
			foreach (XmlFields::elements($entry) as $node) {
				$key = $node->tagName;
				if ($key === 'member') {
					$members[] = XmlFields::text($node);
				} elseif (in_array($key, ['id', 'name', 'description'], true) && !isset($fields[$key])) {
					$fields[$key] = XmlFields::text($node);
				} else {
					throw new InvalidArgumentException('Unexpected or repeated interface group field.');
				}
			}
			if (count($fields) !== 3) {
				throw new InvalidArgumentException('Incomplete interface group record.');
			}
			$group = new InterfaceGroup($fields['id'], $fields['name'], $fields['description'], $members);
			$key = strtolower($group->name);
			if (isset($groups[$group->id]) || isset($names[$key])) {
				throw new InvalidArgumentException('Duplicate interface group identity or name.');
			}
			$groups[$group->id] = $group;
			$names[$key] = true;
		}
		return $groups;
	}

	private static function context(DOMDocument $doc): array {
		$roles = array_filter(InterfaceBinding::diagnosticAssignments($doc), static fn(string $device): bool => !str_starts_with($device, 'ipsec'));
		$allocation = InterfaceBinding::allocation($doc);
		$names = [...$allocation['claimed'], ...array_column($allocation['assignments'], 'role'),
			...array_column(AliasCatalog::Addresses->draft($doc)['aliases'], 'name'), ...array_column(AliasCatalog::Ports->draft($doc)['aliases'], 'name')];
		$labels = [];
		foreach ((new DOMXPath($doc))->query('/freesense/interfaces/*/descr') as $description) {
			$value = XmlFields::text($description, allowCdata: true);
			$names[] = $value;
			$role = $description->parentNode->nodeName;
			if ($value !== '' && isset($roles[$role])) {
				$labels[$role] = $value;
			}
		}
		$names = array_unique(array_map('strtolower', $names));
		sort($names, SORT_STRING);
		return [$roles, $names, $labels];
	}

	public static function snapshot(DOMDocument $doc): array {
		return self::view($doc, self::context($doc));
	}

	private static function view(DOMDocument $doc, array $context): array {
		$rows = array_values(array_map(static fn(InterfaceGroup $group): array => $group->record(), self::catalog($doc)));
		[$roles, $names, $labels] = $context;
		$revision = hash('sha256', "fs-interface-groups-v1\n" . json_encode([$rows, $roles, $names, $labels], JSON_THROW_ON_ERROR));
		return ['revision' => $revision, 'groups' => $rows, 'availableRoles' => $roles, 'roleLabels' => $labels];
	}

	private static function previous(DOMDocument $doc, string $revision, ?string $id, array $context): array {
		$before = self::view($doc, $context);
		if ($revision !== $before['revision']) {
			throw new DomainException('Interface groups or assigned interfaces changed. Refresh before saving.');
		}
		if ($id !== null && !in_array($id, array_column($before['groups'], 'id'), true)) {
			throw new InvalidField('id', 'Select an existing interface group.');
		}
		return $before;
	}

	private static function entry(DOMDocument $doc, string $id): ?DOMElement {
		return (new DOMXPath($doc))->query('/freesense/interface_groups/group[id=' . DOMXPath::quote($id) . ']')->item(0);
	}

	public static function save(DOMDocument $doc, string $revision, ?string $id, string $name, string $description, array $members): array {
		$context = self::context($doc);
		$before = self::previous($doc, $revision, $id, $context);
		$group = new InterfaceGroup($id ?? bin2hex(random_bytes(16)), $name, $description, $members);
		[, $reserved] = $context;
		foreach ($before['groups'] as $other) {
			if ($other['id'] !== $id) {
				$reserved[] = strtolower($other['name']);
			}
		}
		if (in_array(strtolower($name), $reserved, true)) {
			throw new InvalidField('name', 'An interface, alias or interface group already uses this name.');
		}
		if (array_diff($members, array_keys($before['availableRoles']))) {
			throw new InvalidField('members', 'Select enabled assigned interfaces. IPsec VTI devices cannot be group members.');
		}
		$entry = $doc->createElement('group');
		foreach (['id' => $group->id, 'name' => $name, 'description' => $description] as $key => $value) {
			$entry->appendChild($doc->createElement($key))->appendChild($doc->createTextNode($value));
		}
		foreach ($members as $role) {
			$entry->appendChild($doc->createElement('member', $role));
		}
		$old = $id === null ? null : self::entry($doc, $id);
		if ($old !== null) {
			$old->replaceWith($entry);
		} else {
			$section = self::section($doc) ?? $doc->documentElement->appendChild($doc->createElement('interface_groups'));
			$section->appendChild($entry);
		}
		return self::view($doc, $context);
	}

	public static function remove(DOMDocument $doc, string $revision, string $id): array {
		$context = self::context($doc);
		self::previous($doc, $revision, $id, $context);
		$selector = DOMXPath::quote('group:' . $id);
		$rules = (new DOMXPath($doc))
			->query("/freesense/firewall/rule[@interface=$selector or @source=$selector or @destination=$selector or contains(concat(',', @interfaces, ','), concat(',', $selector, ','))]");
		if ($rules->length !== 0) {
			throw new DomainException('A saved firewall rule references this interface group.');
		}
		self::entry($doc, $id)->remove();
		return self::view($doc, $context);
	}
}
