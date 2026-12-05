<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\Aliases\UrlAlias;
use FreeSense\Firewall\Aliases\UrlAliases;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;

/**
 * Firewall > Aliases > All (the pinned firewall_aliases.php?tab=all): every alias of the three lists in one table, with its type, a
 * shortened value list and the tab that edits it. Read only; the IP, Ports and URLs tabs keep the editors.
 */
final readonly class AliasOverviewPage implements PageReader {
	public const string PAGE = '/firewall/aliases/all';
	/** Values listed per alias; `count` is the full number. */
	public const int VALUES = 8;

	/** Kind > the tab path that edits it. */
	private const array TABS = ['address' => '/firewall/aliases', 'port' => '/firewall/aliases/ports', 'url' => '/firewall/aliases/urls'];

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$rows = [];
		foreach (AliasCatalog::Addresses->draft($document)['aliases'] as $alias) {
			$rows[] = self::row($alias['name'], 'address', 'Address', $alias['members'], (string)($alias['descr'] ?? ''));
		}
		foreach (AliasCatalog::Ports->draft($document)['aliases'] as $alias) {
			$rows[] = self::row($alias['name'], 'port', 'Port', $alias['members'], (string)($alias['descr'] ?? ''));
		}
		foreach (UrlAliases::draft($document)['aliases'] as $alias) {
			$rows[] = self::row($alias['name'], 'url', UrlAlias::TYPES[$alias['type']] ?? $alias['type'], $alias['urls'], '');
		}
		usort($rows, static fn(array $a, array $b): int => strnatcasecmp($a['name'], $b['name']) ?: strcmp($a['kind'], $b['kind']));
		return new ManagementResponse(200, ['data' => ['aliases' => $rows]]);
	}

	private static function row(string $name, string $kind, string $type, array $values, string $descr): array {
		return ['name' => $name, 'kind' => $kind, 'type' => $type, 'values' => array_slice(array_values($values), 0, self::VALUES),
			'count' => count($values), 'descr' => $descr, 'path' => self::TABS[$kind]];
	}
}
