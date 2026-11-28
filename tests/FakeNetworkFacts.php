<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\System\Native\NetworkFacts;

/** Synthetic routing, neighbour and socket facts for tests: set the public lists; a family without rows is empty. */
final class FakeNetworkFacts implements NetworkFacts {
	/** @var list<array{string,?int}> routes() calls: family and fib, in order */
	public array $asked = [];
	/** @var array<string,list<array<string,mixed>>> routes by family */
	public array $routes = [];
	/** @var array<string,list<array<string,mixed>>> neighbours by family */
	public array $neighbours = [];
	/** @var array<string,list<array<string,mixed>>> sockets by family */
	public array $sockets = [];
	/** @var array<string,array<int,list<array<string,mixed>>>> routes by family and fib, used before $routes */
	public array $fibs = [];
	/** @var ?Closure(string,?int):(list<array<string,mixed>>|null) asked first, for tables that follow state the test changes */
	public ?Closure $routeResolver = null;
	public bool $fail = false;

	public function routes(string $family, ?int $fib = null): array {
		$this->asked[] = [$family, $fib];
		$this->refuse();
		$resolved = $this->routeResolver === null ? null : ($this->routeResolver)($family, $fib);
		return $resolved ?? $this->fibs[$family][$fib ?? 0] ?? $this->routes[$family] ?? [];
	}

	public function neighbours(string $family): array {
		$this->refuse();
		return $this->neighbours[$family] ?? [];
	}

	public function sockets(string $family): array {
		$this->refuse();
		return $this->sockets[$family] ?? [];
	}

	/** @var list<array<string,mixed>> */
	public array $bpf = [];
	/** @var array<string,list<array<string,mixed>>> stations by device */
	public array $stations = [];

	public function bpf(): array {
		$this->refuse();
		return $this->bpf;
	}

	public function wlanStations(string $device): array {
		$this->refuse();
		return $this->stations[$device] ?? [];
	}

	private function refuse(): void {
		if ($this->fail) {
			throw new RuntimeException('The system query was refused or failed.');
		}
	}
}
