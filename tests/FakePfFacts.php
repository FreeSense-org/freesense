<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\System\Native\PfFacts;

/** Synthetic packet filter facts for tests: set the public lists; an unset list is empty. */
final class FakePfFacts implements PfFacts {
	/** @var list<string> every call, as "name" or "name:argument", in order */
	public array $asked = [];
	/** @var array<string,mixed> */
	public array $status = ['running' => false, 'since' => 0, 'counters' => [], 'traffic' => []];
	/** @var list<array<string,mixed>> */
	public array $tables = [];
	/** @var array<string,list<array<string,mixed>>> addresses by table name */
	public array $tableAddresses = [];
	/** @var list<array<string,mixed>> */
	public array $states = [];
	/** @var list<array{name:string,limit:int}> */
	public array $limits = [];
	/** @var list<array{name:string,value:int,unit:string,text:string}> */
	public array $timeouts = [];
	/** @var list<array<string,mixed>> */
	public array $interfaces = [];
	/** @var list<array<string,mixed>> */
	public array $rules = [];
	/** @var list<array<string,mixed>> */
	public array $labels = [];
	/** @var list<array<string,mixed>> */
	public array $sources = [];
	/** @var list<array<string,mixed>> */
	public array $queues = [];
	/** @var list<string> */
	public array $anchors = [];
	/** @var list<array<string,mixed>> */
	public array $ethernet = [];
	public bool $fail = false;

	public function pfStatus(): array {
		return $this->answer('pfStatus', $this->status);
	}

	public function pfTables(): array {
		return $this->answer('pfTables', $this->tables);
	}

	public function pfTable(string $name): array {
		return $this->answer('pfTable:' . $name, $this->tableAddresses[$name] ?? []);
	}

	public function pfStates(?int $limit = null): array {
		$rows = $limit === null ? $this->states : array_slice($this->states, 0, $limit);
		return $this->answer('pfStates' . ($limit === null ? '' : ':' . $limit),
			['states' => $rows, 'total' => count($this->states), 'truncated' => count($rows) < count($this->states)]);
	}

	public function pfLimits(): array {
		return $this->answer('pfLimits', $this->limits);
	}

	public function pfTimeouts(): array {
		return $this->answer('pfTimeouts', $this->timeouts);
	}

	public function pfInterfaces(?string $name = null): array {
		$rows = $name === null ? $this->interfaces : array_values(array_filter($this->interfaces, static fn(array $row): bool => ($row['name'] ?? null) === $name));
		return $this->answer('pfInterfaces' . ($name === null ? '' : ':' . $name), $rows);
	}

	public function pfRules(): array {
		return $this->answer('pfRules', $this->rules);
	}

	public function pfLabels(): array {
		return $this->answer('pfLabels', $this->labels);
	}

	public function pfSources(): array {
		return $this->answer('pfSources', $this->sources);
	}

	public function pfQueues(): array {
		return $this->answer('pfQueues', $this->queues);
	}

	public function pfAnchors(): array {
		return $this->answer('pfAnchors', $this->anchors);
	}

	public function pfEthernet(): array {
		return $this->answer('pfEthernet', $this->ethernet);
	}

	private function answer(string $call, mixed $result): mixed {
		$this->asked[] = $call;
		if ($this->fail) {
			throw new RuntimeException('The system query was refused or failed.');
		}
		return $result;
	}
}
