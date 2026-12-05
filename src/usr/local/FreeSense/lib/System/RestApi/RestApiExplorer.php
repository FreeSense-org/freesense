<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\RestApi;

use FreeSense\Auth\ApiIdentity;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\PageCatalog;
use Throwable;

/**
 * The endpoint list of the API Explorer, generated from the registered pages (read operations) and commands (writes), cut to
 * what the caller may use. Only field names, types and limits are listed: never a stored value.
 */
final class RestApiExplorer {
	/** @return list<array<string,mixed>> */
	public static function endpoints(ApiIdentity $identity, string $prefix = '/usr/local'): array {
		$list = [];
		foreach (PageCatalog::standard()->pages as $page) {
			if (!$identity->allows($page->readGrant)) {
				continue;
			}
			$list[] = ['id' => $page->id, 'group' => $page->menuParent ?? $page->menuSection, 'method' => 'GET', 'path' => PageCatalog::API_PREFIX . $page->path,
				'summary' => $page->title, 'grant' => $page->readGrant->value, 'tryable' => $page->queryFields === [], 'query' => array_keys($page->queryFields), 'fields' => []];
		}
		foreach (ManagementRouter::systemCommands($prefix) as $id => $command) {
			if (!$identity->allows($command->permission())) {
				continue;
			}
			try {
				$schema = $command->schema();
			} catch (Throwable) {
				$schema = ['fields' => []];
			}
			$fields = [];
			foreach ((array)($schema['fields'] ?? []) as $name => $spec) {
				$fields[] = ['name' => (string)$name, 'type' => (string)($spec['type'] ?? 'string'), 'required' => (bool)($spec['required'] ?? false)]
					+ array_intersect_key($spec, ['multiple' => true]);
			}
			$list[] = ['id' => $id, 'group' => 'Commands', 'method' => $schema['method'] ?? 'PUT', 'path' => $command->path(), 'summary' => $id,
				'grant' => $command->permission()->value, 'tryable' => false, 'encoding' => $schema['encoding'] ?? 'json', 'fields' => $fields];
		}
		usort($list, static fn(array $a, array $b): int => [$a['group'], $a['path'], $a['method']] <=> [$b['group'], $b['path'], $b['method']]);
		return $list;
	}
}
