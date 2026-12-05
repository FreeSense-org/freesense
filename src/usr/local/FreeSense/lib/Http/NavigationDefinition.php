<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use InvalidArgumentException;

/**
 * The single navigation definition of the management shell: the menu (MenuCatalog) and the tab groups (TabGroups).
 * The payload the session reply carries is `navigation()`: `{menu: sections, tabs: {groupId: group}}`, both filtered by the
 * session's permissions, the appliance facts and the installed package pages.
 *
 * A tab names a registered page, a shell path with its grant, or is declared not ported yet. The constructor rejects every other
 * target, so a tab can never point at a page that does not exist. Generated groups (one tab per interface) are expanded from
 * the facts of the appliance; an interface is only linked when its page exists (`portedFor`), the others are greyed.
 */
final readonly class NavigationDefinition {
	/** Kinds of generated tab groups and the interface fact each one filters on. */
	public const array GENERATED = ['rules', 'static', 'ipv6-ra', 'wireless'];

	/** @var array<string,array<string,mixed>> group id > group */
	public array $tabGroups;

	/**
	 * @param list<array<string,mixed>> $tabGroups TabGroups::standard()
	 * @param list<string> $pageIds ids of the registered pages a tab may name
	 * @param callable(string):bool $knownPath whether a shell path (without query) is served by a page
	 */
	public function __construct(public MenuCatalog $menu, array $tabGroups, array $pageIds, callable $knownPath) {
		$groups = [];
		foreach ($tabGroups as $group) {
			if (!preg_match('/\A[a-z][a-z0-9-]{0,63}\z/', $group['id']) || isset($groups[$group['id']])) {
				throw new InvalidArgumentException("The tab group id {$group['id']} is invalid or declared twice.");
			}
			if (isset($group['generated']) && !in_array($group['generated'], self::GENERATED, true)) {
				throw new InvalidArgumentException("The tab group {$group['id']} names an unknown generator.");
			}
			if (isset($group['generated'], $group['template']) && !str_contains($group['template'], '{id}')) {
				throw new InvalidArgumentException("The tab group {$group['id']} template needs an {id} placeholder.");
			}
			if (isset($group['condition']) && !in_array($group['condition'], MenuCatalog::CONDITIONS, true)) {
				throw new InvalidArgumentException("The tab group {$group['id']} names an unknown condition.");
			}
			foreach ($group['items'] as $item) {
				$targets = (isset($item['pageId']) ? 1 : 0) + (isset($item['path']) ? 1 : 0) + (($item['notPorted'] ?? false) === true ? 1 : 0);
				if ($targets !== 1 || !is_string($item['label']) || $item['label'] === '') {
					throw new InvalidArgumentException("A tab of {$group['id']} must name exactly one of a page id, a path or a not-yet-ported entry.");
				}
				if (isset($item['icon']) && (!is_string($item['icon']) || preg_match('/\A(?:fa-[a-z0-9-]{1,40})\z/', $item['icon']) !== 1)) {
					throw new InvalidArgumentException("The tab {$item['label']} of {$group['id']} names an invalid icon.");
				}
				if (isset($item['pageId']) && !in_array($item['pageId'], $pageIds, true)) {
					throw new InvalidArgumentException("The tab {$item['label']} of {$group['id']} names the unknown page {$item['pageId']}.");
				}
				if (isset($item['path'])) {
					if (!isset($item['grant']) || !$knownPath(explode('?', $item['path'], 2)[0])) {
						throw new InvalidArgumentException("The tab {$item['label']} of {$group['id']} names a path no page serves, or no grant.");
					}
					foreach ($item['related'] ?? [] as $related) {
						// A related entry may name one view of a page (`/status/logs/system?log=boot`): the path is what must exist.
						if (!$knownPath(explode('?', $related, 2)[0])) {
							throw new InvalidArgumentException("The tab {$item['label']} of {$group['id']} lists the unknown related path $related.");
						}
					}
				}
			}
			$groups[$group['id']] = $group;
		}
		foreach ($groups as $group) {
			if (isset($group['parent']) && (!isset($groups[$group['parent']]) || isset($groups[$group['parent']]['parent']))) {
				throw new InvalidArgumentException("The tab group {$group['id']} names an unknown or nested parent.");
			}
		}
		$this->tabGroups = $groups;
	}

	/** The navigation shipped with the System. Built once per process. */
	public static function standard(): self {
		static $definition = null;
		return $definition ??= new self(MenuCatalog::standard(), TabGroups::standard(),
			array_map(static fn(PageDefinition $page): string => $page->id, PageCatalog::standard()->pages),
			static fn(string $path): bool => ManagementRoute::resolve($path) !== null || PageCatalog::standard()->match($path) !== null);
	}

	/** @return list<string> ids of the tab groups pages may name */
	public function tabGroupIds(): array {
		return array_keys($this->tabGroups);
	}

	/**
	 * @param array<string,mixed> $permissions the session permission flags
	 * @param list<array<string,mixed>> $registered PageCatalog::navigationFor() of the identity
	 * @return array{menu:list<array<string,mixed>>,tabs:array<string,array<string,mixed>>}
	 */
	public function navigation(array $permissions, MenuFacts $facts, array $registered = [], array $packagePages = [], array $servicePages = []): array {
		$tabs = $this->tabs($permissions, $facts, $registered);
		$groups = [];
		foreach ($packagePages as $page) {
			if (isset($page['tab'], $page['path'])) {
				$groups[$page['tab']['group']][] = $page;
			}
		}
		foreach ($groups as $group => $members) {
			usort($members, static fn(array $a, array $b): int => [$a['tab']['order'], $a['id']] <=> [$b['tab']['order'], $b['id']]);
			$id = 'package-' . $group;
			$tabs[$id] = ['id'=>$id, 'label'=>ucfirst($group), 'items'=>array_map(static fn(array $p): array =>
				['label'=>$p['tab']['label'], 'path'=>$p['path'], 'ported'=>true], $members)];
		}
		return ['menu' => $this->menu->navigation($permissions, $facts, $registered, $packagePages, $servicePages),
			'tabs' => $tabs];
	}

	/**
	 * Every tab group the identity can use: tabs it may not open are removed, not-yet-ported tabs stay greyed, generated groups are expanded.
	 * @param list<array<string,mixed>> $registered
	 * @return array<string,array<string,mixed>> group id > {id,label,parent?,items:[{label,path,ported,related?,hint?}]}
	 */
	public function tabs(array $permissions, MenuFacts $facts, array $registered = []): array {
		$held = static fn(string $flag): bool => ($permissions[$flag] ?? false) === true;
		$pages = [];
		foreach ($registered as $page) {
			if (($page['allowed']['read'] ?? true) !== false) {
				$pages[$page['id']] = $page;
			}
		}
		$result = [];
		foreach ($this->tabGroups as $group) {
			if (isset($group['condition']) && !$facts->holds($group['condition'])) {
				continue;
			}
			$items = [];
			foreach ($group['items'] as $item) {
				$entry = $this->resolve($item, $held, $pages);
				if ($entry !== null) {
					$items[] = $entry;
				}
			}
			if (isset($group['generated'])) {
				array_push($items, ...$this->expand($group, $facts, $held));
			}
			$out = ['id' => $group['id'], 'label' => $group['label'], 'items' => $items];
			if (isset($group['parent'])) {
				$out['parent'] = $group['parent'];
			}
			if ($items !== []) {
				$result[$group['id']] = $out;
			}
		}
		return $result;
	}

	/** @return array<string,mixed>|null null when the identity may not open the tab */
	private function resolve(array $item, callable $held, array $pages): ?array {
		if (($item['notPorted'] ?? false) === true) {
			return ['label' => $item['label'], 'path' => null, 'ported' => false, 'hint' => MenuCatalog::NOT_PORTED];
		}
		if (isset($item['pageId'])) {
			if (!isset($pages[$item['pageId']])) {
				return null;
			}
			$path = $pages[$item['pageId']]['path'];
		} else {
			if (!$held($item['grant'])) {
				return null;
			}
			$path = $item['path'];
		}
		$entry = ['label' => $item['label'], 'path' => $path, 'ported' => true];
		if (isset($item['icon'])) {
			$entry['icon'] = $item['icon'];
		}
		if (isset($item['related'])) {
			$entry['related'] = $item['related'];
		}
		return $entry;
	}

	/**
	 * One tab per interface that the group's generator keeps. Interfaces without a page of their own are listed greyed.
	 * @return list<array<string,mixed>>
	 */
	private function expand(array $group, MenuFacts $facts, callable $held): array {
		$items = [];
		foreach ($facts->interfaces() as $interface) {
			$keep = match ($group['generated']) {
				'rules' => true,
				// The DHCP server: enabled static internal interfaces, never the WAN or another uplink.
				'static' => ($interface['ipv4'] ?? '') === 'static' && ($interface['prefix4'] ?? 0) < 31
					&& $interface['id'] !== 'wan' && ($interface['unserved'] ?? false) !== true,
				'ipv6-ra' => in_array($interface['ipv6'] ?? '', ['static', 'track6', 'none'], true),
				'wireless' => ($interface['wireless'] ?? false) === true,
			};
			if (!$keep) {
				continue;
			}
			$ported = isset($group['template']) && isset($group['grant']) && $held($group['grant'])
				&& (!isset($group['portedFor']) || in_array($interface['id'], $group['portedFor'], true));
			if (isset($group['template']) && isset($group['grant']) && !$held($group['grant']) && ($group['portedFor'] ?? null) === null) {
				continue;
			}
			if (!$ported) {
				$items[] = ['label' => $interface['label'], 'path' => null, 'ported' => false, 'hint' => MenuCatalog::NOT_PORTED];
				continue;
			}
			$path = str_replace('{id}', rawurlencode($interface['id']), $group['template']);
			// Sub pages of one interface keep its tab current.
			$related = array_map(static fn(string $page): string => $path . $page, $group['subPages'] ?? []);
			$items[] = ['label' => $interface['label'], 'path' => $path, 'ported' => true] + ($related === [] ? [] : ['related' => $related]);
		}
		return $items;
	}
}
