<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use DOMElement;
use FreeSense\Firewall\Aliases\AddressAliases;
use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\Aliases\AliasGraph;
use FreeSense\Firewall\Aliases\PortIntervals;
use FreeSense\Firewall\Aliases\UrlAlias;
use FreeSense\Firewall\Aliases\UrlAliases;
use FreeSense\Firewall\Aliases\UrlTables;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * Host, network and port aliases become the two 2.0 catalogs, URL and URL table aliases the downloaded ones. An alias is
 * converted whole or not at all: a missing member would change what the rules using it match.
 */
final class AliasConverter implements SectionConverter {
	public function sections(): array {
		return ['aliases'];
	}

	public function convert(ImportContext $context): void {
		$source = [];
		foreach ($context->entries('aliases/alias') as $alias) {
			$name = ImportContext::text($alias, 'name');
			if ($name === '' || isset($source[$name])) {
				$context->unsupported("Alias \"$name\": the name is empty or used twice.");
				continue;
			}
			$source[$name] = $alias;
			if (ImportContext::text($alias, 'descr') !== '' || ImportContext::text($alias, 'detail') !== '') {
				$context->note('Alias descriptions and notes per entry are not stored by 2.0.');
			}
		}
		$converted = $folded = $lists = [];
		foreach ($source as $name => $alias) {
			$name = (string)$name;
			try {
				$type = ImportContext::text($alias, 'type');
				if (isset(UrlAlias::TYPES[$type])) {
					AliasGraph::requireName($name);
					if (isset($folded[strtolower($name)])) {
						throw new InvalidArgumentException('another alias has the same name in a different case');
					}
					$lists[$name] = $this->list($context, $name, $type, $alias);
					$folded[strtolower($name)] = true;
					continue;
				}
				$kind = match ($type) {
					'host', 'network' => AliasCatalog::Addresses,
					'port' => AliasCatalog::Ports,
					default => throw new InvalidArgumentException("the type \"$type\" is not supported"),
				};
				AliasGraph::requireName($name);
				if (isset($folded[strtolower($name)])) {
					throw new InvalidArgumentException('another alias has the same name in a different case');
				}
				$converted[$name] = [$kind, $this->members($kind, ImportContext::text($alias, 'address'), $source)];
				$folded[strtolower($name)] = true;
			} catch (InvalidArgumentException | InvalidField $error) {
				$context->unsupported("Alias \"$name\" is not imported: " . rtrim($error->getMessage(), '.') . '.');
			}
		}
		$this->dropDangling($context, $converted, $lists);
		if (count($converted) > AddressAliases::MAX_ALIASES) {
			foreach (array_slice(array_keys($converted), AddressAliases::MAX_ALIASES) as $name) {
				$context->unsupported("Alias \"$name\" is not imported: 2.0 holds at most " . AddressAliases::MAX_ALIASES . ' aliases.');
				unset($converted[$name]);
			}
			$this->dropDangling($context, $converted, $lists);
		}
		if ($converted === [] && $lists === []) {
			return;
		}
		$section = $context->targetSection('aliases');
		foreach ($converted as $name => [$kind, $members]) {
			$entry = $context->element($section, $kind->value);
			$context->element($entry, 'name', (string)$name);
			foreach ($members as $member) {
				$context->element($entry, 'member', $member);
			}
			$context->aliases[(string)$name] = $kind === AliasCatalog::Addresses ? 'address' : 'port';
		}
		foreach ($lists as $name => $list) {
			$entry = $context->element($section, UrlAliases::ELEMENT);
			$context->element($entry, 'name', (string)$name);
			$context->element($entry, 'type', $list->type);
			foreach ($list->urls as $url) {
				$context->element($entry, 'url', $url);
			}
			if ($list->table()) {
				$context->element($entry, 'updatefreq', (string)$list->days);
			}
			foreach ($list->members as $member) {
				$context->element($entry, 'member', $member);
			}
			$context->aliases[(string)$name] = $list->ports() ? 'port' : 'address';
		}
	}

	/**
	 * 1.2 keeps the URL list in `aliasurl` (URL types, with the last download in `address`) or `url` and `updatefreq`
	 * (URL tables). A port list must come with its entries, which a URL table of ports does not store.
	 */
	private function list(ImportContext $context, string $name, string $type, DOMElement $alias): UrlAlias {
		$table = str_starts_with($type, 'urltable');
		$urls = [];
		foreach (ImportContext::children($alias, $table ? 'url' : 'aliasurl') as $url) {
			$urls[] = trim($url->textContent);
		}
		$members = [];
		if (!$table) {
			$ports = $type === 'url_ports';
			foreach (preg_split('/\s+/', ImportContext::text($alias, 'address'), -1, PREG_SPLIT_NO_EMPTY) as $member) {
				$value = $ports ? PortIntervals::canonicalMember(preg_replace('/\A([0-9]+)-([0-9]+)\z/', '$1:$2', $member)) : self::address($member);
				if ($value === null) {
					throw new InvalidArgumentException("\"$member\" in its last downloaded list is not " . ($ports ? 'a port' : 'an address'));
				}
				$members[$value] = $value;
			}
		}
		if ($type === 'urltable_ports' || ($type === 'url_ports' && $members === [])) {
			throw new InvalidArgumentException('2.0 cannot start from a port list without its entries; use a "URL (Ports)" alias that has been downloaded');
		}
		$frequency = ImportContext::text($alias, 'updatefreq');
		$list = UrlAlias::of($name, $type, $urls, $table && ctype_digit($frequency) && (int)$frequency > 0 ? (int)$frequency : null,
			count($members) > AddressAliases::MAX_MEMBERS ? [] : array_values($members));
		if (!$list->ports()) {
			if (count($members) > AddressAliases::MAX_MEMBERS) {
				$context->unsupported("Alias \"$name\": the " . count($members) . ' entries 1.2 had downloaded are more than can be kept ('
					. AddressAliases::MAX_MEMBERS . '); it matches nothing until the first download.');
			}
			if ($list->members === []) {
				$context->unseeded[$name] = true;
			}
			$context->warn("Alias \"$name\" is downloaded after the first start; until then it matches "
				. ($list->members === [] ? 'nothing.' : 'only the ' . count($list->members) . ' entries 1.2 had stored with it.'));
		}
		return $list;
	}

	/** @return list<string> */
	private function members(AliasCatalog $kind, string $text, array $source): array {
		$members = [];
		foreach (preg_split('/\s+/', $text, -1, PREG_SPLIT_NO_EMPTY) as $member) {
			if (isset($source[$member])) {
				$value = '@' . $member;
			} elseif ($kind === AliasCatalog::Ports) {
				$value = PortIntervals::canonicalMember(str_replace('-', ctype_digit(str_replace('-', '', $member)) ? ':' : '-', $member))
					?? throw new InvalidArgumentException("\"$member\" is not a port, port range or port alias");
			} else {
				$value = self::address($member) ?? AddressAliases::hostname($member)
					?? throw new InvalidArgumentException("\"$member\" is not an address, network, full host name or alias (address ranges and single-label names are not supported)");
			}
			$members[$value] = $value;
		}
		if ($members === []) {
			throw new InvalidArgumentException('it has no entries');
		}
		if (count($members) > AddressAliases::MAX_MEMBERS) {
			throw new InvalidArgumentException('it has more than ' . AddressAliases::MAX_MEMBERS . ' entries');
		}
		return array_values($members);
	}

	/** The canonical address or network; host bits of a network are cleared, as PF does when 1.2 loads it. */
	public static function address(string $value): ?string {
		if (preg_match('#\A([0-9a-fA-F:.]+)/([0-9]{1,3})\z#', $value, $match) === 1) {
			$packed = @inet_pton($match[1]);
			$bits = (int)$match[2];
			if ($packed === false || $bits > strlen($packed) * 8) {
				return null;
			}
			for ($i = 0; $i < strlen($packed); $i++) {
				$keep = max(0, min(8, $bits - $i * 8));
				$packed[$i] = chr(ord($packed[$i]) & (0xff << (8 - $keep)) & 0xff);
			}
			$value = inet_ntop($packed) . '/' . $bits;
		}
		return IpLiteral::parse($value) === null ? null : AddressAliases::canonicalLiteral($value);
	}

	/** Remove aliases whose references cannot be resolved within their own catalog (missing, refused or circular). */
	private function dropDangling(ImportContext $context, array &$converted, array $lists): void {
		do {
			$removed = false;
			foreach ($converted as $name => [$kind, $members]) {
				$definitions = [];
				foreach ($lists as $other => $list) {
					if ($list->ports() === ($kind === AliasCatalog::Ports)) {
						$definitions[$other] = $list->ports() ? $list->members : [UrlTables::EXTERNAL];
					}
				}
				foreach ($converted as $other => [$otherKind, $otherMembers]) {
					if ($otherKind === $kind) {
						$definitions[$other] = $otherMembers;
					}
				}
				try {
					// Validating one alias at a time names exactly the one that depends on something missing.
					(new AliasGraph($definitions))->resolve([(string)$name]);
				} catch (InvalidArgumentException | InvalidField $error) {
					$context->unsupported("Alias \"$name\" is not imported: " . $error->getMessage());
					unset($converted[$name]);
					$removed = true;
					break;
				}
			}
		} while ($removed);
	}
}
