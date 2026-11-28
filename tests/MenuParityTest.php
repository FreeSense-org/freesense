<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

/*
 * Parity of the 2.0 navigation with the Development 1.2 menu (fixtures/old-menu.json, from head.inc and fs_menu.inc).
 * Compares section, group and item order, plain labels (no middle dot), icons and condition coverage. Every difference
 * is listed; the test fails on any difference that is not in fixtures/old-menu-deviations.json.
 *
 * The new tree comes from FreeSense\Http\MenuCatalog::standard()->navigation() with every permission and condition held, or from the JSON file named
 * by FS_MENU_JSON (a navigation payload).
 * Deviation entry: {"diff": "<code> <path>", "reason": "..."}; codes: section-missing, section-extra, section-order,
 * section-label, section-icon, group-missing, group-extra, group-order, group-label, group-icon, item-missing,
 * item-extra, item-order, item-group, label-dot, item-icon, condition-missing.
 */

use FreeSense\Http\MenuCatalog;
use FreeSense\Http\MenuFacts;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

/** @return array<string, mixed> */
function mpJson(string $file): array {
	$data = json_decode((string)file_get_contents($file), true, 512, JSON_THROW_ON_ERROR);
	if (!is_array($data)) {
		throw new RuntimeException("$file is not a JSON object.");
	}
	return $data;
}

/** @return list<array<string, mixed>> */
function mpNewSections(): array {
	$file = getenv('FS_MENU_JSON');
	if (is_string($file) && $file !== '') {
		$data = mpJson($file);
		return array_values($data['navigation']['sections'] ?? $data['sections'] ?? $data);
	}
	if (!class_exists(MenuCatalog::class)) {
		throw new RuntimeException('FreeSense\Http\MenuCatalog does not exist yet; set FS_MENU_JSON to a navigation payload.');
	}
	/* The menu as an operator holding every permission sees it, with every conditional entry present. */
	$catalog = MenuCatalog::standard();
	$flags = [];
	foreach ($catalog->sections as $section) {
		foreach ($section['groups'] as $group) {
			foreach ($group['items'] as $item) {
				foreach ($item['targets'] ?? [] as [, $read, $edit]) {
					$flags[(string)$read] = true;
					if ($edit !== null) {
						$flags[(string)$edit] = true;
					}
				}
			}
		}
	}
	$facts = new class implements MenuFacts {
		public function holds(string $condition): bool {
			return true;
		}

		public function interfaces(): array {
			return [['id' => 'wan', 'label' => 'WAN'], ['id' => 'lan', 'label' => 'LAN']];
		}
	};
	return array_values($catalog->navigation($flags, $facts));
}

function mpKey(string $text): string {
	return strtolower(trim(html_entity_decode(strip_tags($text))));
}

/** Old items that are placeholders for dynamic or decorative entries; the new tree supplies the real ones. */
function mpSkippable(array $item): bool {
	return $item['label'] === '-DIVIDER-' || str_starts_with((string)$item['label'], '<');
}

/**
 * @param list<array<string, mixed>> $old
 * @param list<array<string, mixed>> $new
 * @return list<string> diff keys
 */
function mpCompare(array $old, array $new): array {
	$diffs = [];
	$newBySection = [];
	foreach ($new as $section) {
		$newBySection[mpKey((string)($section['label'] ?? ''))] = $section;
	}
	$oldKeys = array_map(static fn(array $s): string => mpKey((string)$s['label']), $old);
	$seenKeys = array_values(array_filter(array_map(static fn(array $s): string => mpKey((string)($s['label'] ?? '')), $new),
		static fn(string $k): bool => in_array($k, $oldKeys, true)));
	if ($seenKeys !== array_values(array_intersect($oldKeys, $seenKeys))) {
		$diffs[] = 'section-order ' . implode(' > ', $seenKeys) . ' (old: ' . implode(' > ', $oldKeys) . ')';
	}
	foreach ($new as $section) {
		if (!in_array(mpKey((string)($section['label'] ?? '')), $oldKeys, true)) {
			$diffs[] = 'section-extra ' . ($section['label'] ?? '?');
		}
	}
	foreach ($old as $oldSection) {
		$name = (string)$oldSection['label'];
		$section = $newBySection[mpKey($name)] ?? null;
		if ($section === null) {
			$diffs[] = "section-missing $name";
			continue;
		}
		if (($section['icon'] ?? null) !== $oldSection['icon']) {
			$diffs[] = "section-icon $name";
		}
		$newGroups = [];
		foreach ($section['groups'] ?? [] as $group) {
			$newGroups[mpKey((string)($group['label'] ?? ''))] = $group;
		}
		$oldGroups = array_values(array_filter($oldSection['groups'], static fn(array $g): bool => $g['label'] !== null));
		$oldGroupKeys = array_map(static fn(array $g): string => mpKey((string)$g['label']), $oldGroups);
		$newGroupKeys = array_values(array_filter(array_map(static fn(array $g): string => mpKey((string)($g['label'] ?? '')), $section['groups']
			?? []), static fn(string $k): bool => $k !== ''));
		foreach (array_diff($newGroupKeys, $oldGroupKeys) as $extra) {
			$diffs[] = "group-extra $name/" . $newGroups[$extra]['label'];
		}
		$common = array_values(array_filter($newGroupKeys, static fn(string $k): bool => in_array($k, $oldGroupKeys, true)));
		if ($common !== array_values(array_intersect($oldGroupKeys, $common))) {
			$diffs[] = "group-order $name " . implode(' > ', $common) . ' (old: ' . implode(' > ', $oldGroupKeys) . ')';
		}
		foreach ($oldGroups as $oldGroup) {
			$gname = (string)$oldGroup['label'];
			$group = $newGroups[mpKey($gname)] ?? null;
			if ($group === null) {
				$diffs[] = "group-missing $name/$gname";
			} elseif (($group['icon'] ?? null) !== $oldGroup['icon']) {
				$diffs[] = "group-icon $name/$gname";
			}
		}
		/* Items: label match across the whole section, group assignment and order checked separately. */
		$newItems = [];
		foreach ($section['groups'] ?? [] as $group) {
			foreach ($group['items'] ?? [] as $item) {
				$label = (string)($item['label'] ?? '');
				if (str_contains($label, '·')) {
					$diffs[] = "label-dot $name/$label";
				}
				$newItems[mpKey($label)] = ['item' => $item, 'group' => mpKey((string)($group['label'] ?? ''))];
			}
		}
		$oldOrder = [];
		foreach ($oldSection['groups'] as $oldGroup) {
			foreach ($oldGroup['items'] as $oldItem) {
				if (mpSkippable($oldItem)) {
					continue;
				}
				$key = mpKey((string)$oldItem['label']);
				$oldOrder[] = $key;
				$found = $newItems[$key] ?? null;
				if ($found === null) {
					$diffs[] = "item-missing $name/{$oldItem['label']}";
					continue;
				}
				if ($oldGroup['label'] !== null && $found['group'] !== mpKey((string)$oldGroup['label'])) {
					$diffs[] = "item-group $name/{$oldItem['label']}";
				}
				if ($oldItem['icon'] !== null && ($found['item']['icon'] ?? null) !== $oldItem['icon']) {
					$diffs[] = "item-icon $name/{$oldItem['label']}";
				}
				if ($oldItem['condition'] !== null && !is_array($found['item']['allowed'] ?? null)) {
					$diffs[] = "condition-missing $name/{$oldItem['label']}";
				}
			}
		}
		/* Order is compared inside each group so the allowed-by-group layout is checked as the operator sees it. */
		foreach ($oldSection['groups'] as $oldGroup) {
			$wanted = array_values(array_filter(array_map(static fn(array $i): string => mpSkippable($i) ? '' : mpKey((string)$i['label']), $oldGroup['items'])));
			$actual = [];
			foreach ($section['groups'] ?? [] as $group) {
				if ($oldGroup['label'] !== null && mpKey((string)($group['label'] ?? '')) !== mpKey((string)$oldGroup['label'])) {
					continue;
				}
				foreach ($group['items'] ?? [] as $item) {
					$actual[] = mpKey((string)($item['label'] ?? ''));
				}
			}
			$actual = array_values(array_intersect($actual, $wanted));
			if ($actual !== array_values(array_intersect($wanted, $actual))) {
				$diffs[] = "item-order $name/" . ($oldGroup['label'] ?? '(ungrouped)') . ' ' . implode(' > ', $actual) . ' (old: ' . implode(' > ', $wanted) . ')';
			}
		}
		$oldSet = array_flip($oldOrder);
		foreach ($newItems as $key => $entry) {
			if (!isset($oldSet[$key]) && !($oldSection['dynamic'] ?? false)) {
				$diffs[] = "item-extra $name/" . ($entry['item']['label'] ?? '?');
			}
		}
	}
	return $diffs;
}

function mpCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

$fixtures = __DIR__ . '/fixtures';
$old = mpJson("$fixtures/old-menu.json")['sections'];
mpCheck(count($old) >= 9, 'The old menu fixture is incomplete.');
$deviations = [];
foreach (mpJson("$fixtures/old-menu-deviations.json")['deviations'] ?? [] as $entry) {
	mpCheck(is_string($entry['diff'] ?? null) && is_string($entry['reason'] ?? null) && trim($entry['reason']) !== '', 'A deviation needs "diff" and a non-empty "reason".');
	$deviations[$entry['diff']] = $entry['reason'];
}

/* The comparison itself must detect differences: a mutated copy of the old tree is reported. */
mpCheck(array_filter(mpCompare($old, $old), static fn(string $d): bool => !str_starts_with($d, 'condition-missing')) === [],'The old tree differs from itself.');
$mutated = $old;
$mutated[1]['groups'][0]['items'][0]['label'] = 'Renamed · Item';
$found = mpCompare($old, $mutated);
mpCheck(in_array('item-missing System/Advanced', $found, true) && in_array('label-dot System/Renamed · Item', $found, true), 'The comparison did not detect a renamed item.');

$new = mpNewSections();
$diffs = mpCompare($old, $new);
$undocumented = array_values(array_filter($diffs, static fn(string $d): bool => !isset($deviations[$d])));
$stale = array_values(array_diff(array_keys($deviations), $diffs));

$lines = [];
foreach ($undocumented as $d) {
	$lines[] = "  UNDOCUMENTED $d";
}
foreach ($stale as $d) {
	$lines[] = "  STALE deviation (no longer a difference) $d";
}
if ($lines !== []) {
	fwrite(STDERR, count($diffs) . " differences against the old menu, " . count($undocumented) . " undocumented, " . count($stale) . " stale:\n" . implode("\n", $lines) . "\n");
	exit(1);
}
echo 'Menu parity: ' . count($old) . ' old sections compared, ' . count($diffs) . " documented deviations.\n";
