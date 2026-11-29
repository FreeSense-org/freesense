<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Shaper;

/**
 * One ALTQ queue of an interface tree in the 1.2 element names. The root of a tree is the same record: its name is the
 * interface role and it carries the scheduler, TBR size and the interface bandwidth.
 */
final readonly class AltqQueue {
	/** Elements that are on when they hold any text, as 1.2 reads them. */
	public const array FLAGS = ['enabled', 'default', 'red', 'rio', 'ecn', 'codel', 'borrow'];
	public const array TEXTS = ['priority', 'qlimit', 'bandwidth', 'bandwidthtype', 'scheduler', 'tbrconfig', 'buckets', 'hogs', 'description'];
	/** HFSC service curves; each has the switch and the m1, d, m2 members. */
	public const array CURVES = ['upperlimit', 'realtime', 'linkshare'];

	/**
	 * @param array<string,string> $values texts and set flags ('on') by element name
	 * @param array<string,array{m1:string,d:string,m2:string}> $curves the service curves that are switched on
	 * @param list<AltqQueue> $children
	 */
	public function __construct(public string $name, public array $values = [], public array $curves = [], public array $children = []) {}

	public function text(string $field): string {
		return $this->values[$field] ?? '';
	}

	public function has(string $field): bool {
		return ($this->values[$field] ?? '') !== '';
	}

	public function enabled(): bool {
		return $this->has('enabled');
	}

	/** @param list<AltqQueue> $children */
	public function withChildren(array $children): self {
		return new self($this->name, $this->values, $this->curves, array_values($children));
	}

	public function find(string $name): ?self {
		foreach ($this->children as $child) {
			if ($child->name === $name) return $child;
			if (($found = $child->find($name)) !== null) return $found;
		}
		return null;
	}

	/** The queue whose direct child has this name; null when there is none below this one. */
	public function parentOf(string $name): ?self {
		foreach ($this->children as $child) {
			if ($child->name === $name) return $this;
			if (($found = $child->parentOf($name)) !== null) return $found;
		}
		return null;
	}

	/** A copy of this subtree with one queue replaced (or removed with null). */
	public function replacing(string $name, ?self $replacement): self {
		$children = [];
		foreach ($this->children as $child) {
			if ($child->name !== $name) {
				$children[] = $child->replacing($name, $replacement);
			} elseif ($replacement !== null) {
				$children[] = $replacement;
			}
		}
		return $this->withChildren($children);
	}

	/** @return list<string> the names of every queue below this one */
	public function names(): array {
		$names = [];
		foreach ($this->children as $child) {
			array_push($names, $child->name, ...$child->names());
		}
		return $names;
	}

	/** @return array<string,mixed> */
	public function record(): array {
		return ['name' => $this->name] + $this->values + ($this->curves === [] ? [] : ['curves' => $this->curves])
			+ ['queues' => array_map(static fn(self $child): array => $child->record(), $this->children)];
	}
}
