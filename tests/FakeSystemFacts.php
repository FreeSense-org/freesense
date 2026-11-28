<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\System\Native\SystemFacts;

/** Synthetic kernel facts for tests: set $values, $boot and $swap; a name that is not set behaves like a missing sysctl. */
final class FakeSystemFacts implements SystemFacts {
	/** @var list<string> names asked for, in order */
	public array $asked = [];
	/** @var array<string,int|string|array> */
	public array $values = [];
	/** @var array<string,string> kernel environment values */
	public array $kenv = [];
	/** @var list<array<string,mixed>> interface rows in the shape of the helper's `interfaces` query */
	public array $interfaceRows = [];
	/** @var ?\Closure():list<array<string,mixed>> asked instead of $interfaceRows, for rows that follow state the test changes */
	public ?\Closure $interfaceResolver = null;
	public int $boot = 0;
	public int $seconds = 0;
	/** @var array{devices:int,pages:int,used:int} */
	public array $swap = ['devices' => 0, 'pages' => 0, 'used' => 0];
	public int $pagesize = 4096;
	/** @var array{one:float,five:float,fifteen:float} */
	public array $load = ['one' => 0.0, 'five' => 0.0, 'fifteen' => 0.0];
	/** @var ?\Closure(string):(int|string|array|null) asked first, for values that follow state the test changes; null falls back to $values */
	public ?\Closure $resolver = null;

	/** @param array<string,int|string|array> $values */
	public function __construct(array $values = []) {
		$this->values = $values;
	}

	public function sysctl(string $name): int|string|array {
		$this->asked[] = $name;
		return ($this->resolver === null ? null : ($this->resolver)($name)) ?? $this->values[$name] ?? throw new RuntimeException('The system query was refused or failed.');
	}

	public function sysctlOrNull(string $name): int|string|array|null {
		try {
			return $this->sysctl($name);
		} catch (RuntimeException) {
			return null;
		}
	}

	public function sysctlTree(string $prefix): array {
		$this->asked[] = $prefix . '.*';
		$found = [];
		foreach ($this->values as $name => $value) {
			if ($name === $prefix || str_starts_with($name, $prefix . '.')) {
				$found[$name] = $value;
			}
		}
		return $found;
	}

	public function kenv(string $name): string {
		return $this->kenv[$name] ?? throw new RuntimeException('The system query was refused or failed.');
	}

	public function kenvOrNull(string $name): ?string {
		return $this->kenv[$name] ?? null;
	}

	public function uptime(): array {
		return ['boot' => $this->boot, 'seconds' => $this->seconds];
	}

	public function loadAverage(): array {
		return $this->load;
	}

	public function memory(): array {
		return ['physical' => 0, 'pagesize' => $this->pagesize, 'pages' => [], 'swap' => $this->swap];
	}

	public function mounts(): array {
		return [];
	}

	public function interfaces(): array {
		return $this->interfaceResolver === null ? $this->interfaceRows : ($this->interfaceResolver)();
	}
}
