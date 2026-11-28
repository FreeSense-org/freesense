<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Aliases;

use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Firewall\Nat\OutboundMappings;
use FreeSense\Firewall\Nat\PortForwards;
use DOMDocument;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Network\Interfaces\InterfaceGroups;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

enum AliasCatalog: string {
	case Addresses = 'alias';
	case Ports = 'port_alias';

	private function normalize(array $members): array {
		if (!array_is_list($members) || $members === [] || count($members) > AddressAliases::MAX_MEMBERS) {
			throw new InvalidField('members', 'An alias requires 1 to 128 address or alias members.');
		}
		$result = [];
		foreach ($members as $member) {
			if (!is_string($member)) {
				throw new InvalidField('members', 'Every alias member must be a string.');
			}
			if (str_starts_with($member, '@') && AliasGraph::validName(substr($member, 1))) {
				$value = $member;
			} else {
				$value = ($this === self::Ports ? PortIntervals::canonicalMember($member) : (AddressAliases::canonicalLiteral($member) ?? AddressAliases::hostname($member)));
			}
			if ($value === null) {
				throw new InvalidField('members', $this === self::Ports ? 'Use a port, service, range or @Name.' : 'Use an IP address, aligned network, fully qualified hostname or @Name.');
			}
			if (isset($result[$value])) {
				throw new InvalidField('members', 'Alias members must be unique after normalization.');
			}
			$result[$value] = $value;
		}
		return array_values($result);
	}

	private function read(DOMDocument $doc): array {
		$sections = (new DOMXPath($doc))->query('/freesense/*[local-name()="aliases"]');
		if ($sections->length > 1) {
			throw new InvalidArgumentException('Expected a single alias catalog.');
		}
		$section = $sections->item(0);
		$definitions = $nodes = $folded = [];
		foreach ($section === null ? [] : XmlFields::elements($section) as $entry) {
			if (self::tryFrom($entry->tagName) === null || count($folded) >= AddressAliases::MAX_ALIASES) {
				throw new InvalidArgumentException('Unexpected or excessive alias entries.');
			}
			$name = null;
			$members = [];
			foreach (XmlFields::elements($entry) as $field) {
				if ($field->tagName === 'name' && $name === null) {
					$name = XmlFields::text($field, allowCdata: true);
				} elseif ($field->tagName === 'member' && count($members) < AddressAliases::MAX_MEMBERS) {
					$members[] = XmlFields::text($field, allowCdata: true);
				} else {
					throw new InvalidArgumentException('Unexpected or excessive fields in an alias.');
				}
			}
			AliasGraph::requireName($name ?? '');
			if (isset($folded[strtolower($name)])) {
				throw new InvalidArgumentException('Duplicate alias name.');
			}
			$folded[strtolower($name)] = true;
			if ($entry->tagName !== $this->value) {
				continue;
			}
			$definitions[$name] = $this->normalize($members);
			$nodes[$name] = $entry;
		}
		return [$section, $definitions, $nodes, $folded];
	}

	private function snapshot(array $definitions): array {
		ksort($definitions, SORT_STRING);
		$aliases = [];
		foreach ($definitions as $name => $members) {
			$aliases[] = ['name' => $name, 'members' => $members];
		}
		return ['revision' => hash('sha256', ($this === self::Ports ? "freesense-port-aliases-v1\n" : "freesense-address-aliases-v1\n")
			. json_encode($aliases, JSON_THROW_ON_ERROR)), 'aliases' => $aliases];
	}

	public function draft(DOMDocument $doc): array {
		[, $definitions] = $this->read($doc);
		new AliasGraph($definitions);
		return $this->snapshot($definitions);
	}

	public function forRules(DOMDocument $doc, array $rules): array {
		[, $definitions] = $this->read($doc);
		$graph = new AliasGraph($definitions);
		return $this === self::Ports ? PortAliasBindings::resolve($graph, $rules) : $graph->forRules($rules);
	}

	private function validateReferences(array $definitions, array $rules): array {
		$graph = new AliasGraph($definitions);
		if ($this === self::Addresses) {
			return $graph->validateRules($rules);
		}
		PortAliasBindings::resolve($graph, $rules);
		return array_keys(PortAliasBindings::required($rules));
	}

	public function validateRules(DOMDocument $doc, array $rules): void {
		[, $definitions] = $this->read($doc);
		$this->validateReferences($definitions, $rules);
	}

	private function edit(DOMDocument $doc, string $revision): array {
		if (!preg_match('/\A[a-f0-9]{64}\z/', $revision)) {
			throw new InvalidArgumentException('Expected an alias revision.');
		}
		[$section, $definitions, $nodes, $folded] = $this->read($doc);
		new AliasGraph($definitions);
		if (!hash_equals($this->snapshot($definitions)['revision'], $revision)) {
			throw new DomainException('Aliases changed. Refresh before saving.');
		}
		return [$section, $definitions, $nodes, $folded];
	}

	public function put(DOMDocument $doc, string $revision, string $name, array $members): array {
		[$section, $definitions, $nodes, $folded] = $this->edit($doc, $revision);
		AliasGraph::requireName($name);
		foreach (InterfaceGroups::catalog($doc) as $group) {
			if (strcasecmp($group->name, $name) === 0) {
				throw new InvalidField('name', 'An interface group already uses this name.');
			}
		}
		if (!isset($definitions[$name]) && (count($folded) >= AddressAliases::MAX_ALIASES || isset($folded[strtolower($name)]))) {
			throw new InvalidField('name', 'Alias capacity or a case-insensitive name collision prevents this change.');
		}
		$normalized = $this->normalize($members);
		$same = ($definitions[$name] ?? null) === $normalized;
		$definitions[$name] = $normalized;
		$this->validateReferences($definitions, StoredPolicy::fromDocument($doc)['rules']);
		$updated = new AliasGraph($definitions);
		PortForwards::checkCatalog($doc, $this, $updated);
		OutboundMappings::checkCatalog($doc, $this, $updated);
		if (!$same) {
			$entry = $doc->createElement($this->value);
			$entry->appendChild($doc->createElement('name', $name));
			foreach ($normalized as $member) {
				$entry->appendChild($doc->createElement('member', $member));
			}
			$section ??= $doc->documentElement->appendChild($doc->createElement('aliases'));
			if (isset($nodes[$name])) {
				$section->replaceChild($entry, $nodes[$name]);
			} else {
				$section->appendChild($entry);
			}
		}
		return $this->snapshot($definitions);
	}

	public function remove(DOMDocument $doc, string $revision, string $name): array {
		[$section, $definitions, $nodes, $folded] = $this->edit($doc, $revision);
		if (!isset($nodes[$name])) {
			throw new InvalidField('name', 'The selected alias does not exist.');
		}
		foreach ($definitions as $members) {
			if (in_array('@' . $name, $members, true)) {
				throw new InvalidField('name', 'Another alias references this name.');
			}
		}
		$names = $this->validateReferences($definitions, StoredPolicy::fromDocument($doc)['rules']);
		if (in_array($name, $names, true)) {
			throw new InvalidField('name', 'A saved firewall rule references this alias.');
		}
		unset($definitions[$name]);
		$updated = new AliasGraph($definitions);
		PortForwards::checkCatalog($doc, $this, $updated);
		OutboundMappings::checkCatalog($doc, $this, $updated);
		$section->removeChild($nodes[$name]);
		return $this->snapshot($definitions);
	}
}
