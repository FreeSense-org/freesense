<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Sysctl;

/** The merged view of built-in defaults and saved custom tunables, in the 1.2 precedence: defaults first, custom overrides them. */
final readonly class TunableCatalog {
	public function __construct(private TunableDefaults $defaults, private TunableStore $store) {}

	/**
	 * Optional: built-in defaults (skipped when the kernel lacks them). Required: custom values other than "default".
	 * @return array{required:array<string,string>,optional:array<string,string>}
	 */
	public function effective(): array {
		$optional = array_map(static fn(array $entry): string => $entry[0], $this->defaults->all());
		$required = [];
		foreach ($this->store->all() as $item) {
			if (!$item->value->isDefault()) {
				$required[$item->name->value] = $item->value->value;
			}
		}
		return ['required' => $required, 'optional' => $optional];
	}

	/** Identifies the set of values boot or Apply must have applied. */
	public function revision(): string {
		return hash('sha256', "freesense-effective-tunables-v1\n" . json_encode($this->effective(), JSON_THROW_ON_ERROR));
	}

	/**
	 * Custom entries first, then the untouched defaults, each group in natural name order.
	 * @param array<string,string> $running values reported by the kernel
	 * @return list<array{id:string,name:string,value:string,usesDefault:bool,defaultValue:?string,descr:string,note:string,state:string,running:?string}>
	 */
	public function rows(array $running): array {
		$rows = [];
		$custom = [];
		$known = $this->defaults->all();
		foreach ($this->store->all() as $item) {
			$default = $this->defaults->value($item->name->value);
			$custom[$item->name->value] = true;
			$rows[] = ['id' => $item->id(), 'name' => $item->name->value,
				'value' => $item->value->isDefault() ? ($default ?? '') : $item->value->value, 'usesDefault' => $item->value->isDefault(),
				'defaultValue' => $default, 'descr' => $item->description !== '' ? $item->description : ($known[$item->name->value][1] ?? ''),
				'note' => $item->description, 'state' => 'custom', 'running' => $running[$item->name->value] ?? null];
		}
		usort($rows, static fn(array $a, array $b): int => strnatcmp($a['name'], $b['name']));
		foreach ($known as $name => [$value, $description]) {
			if (!isset($custom[$name])) {
				$rows[] = ['id' => md5($name), 'name' => $name, 'value' => $value, 'usesDefault' => true, 'defaultValue' => $value,
					'descr' => $description, 'note' => '', 'state' => 'default', 'running' => $running[$name] ?? null];
			}
		}
		return $rows;
	}

	/** @return list<string> every name the page shows */
	public function names(): array {
		$names = array_keys($this->defaults->all());
		foreach ($this->store->all() as $item) {
			$names[] = $item->name->value;
		}
		return array_values(array_unique($names));
	}
}
