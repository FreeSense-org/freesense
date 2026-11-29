<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Shaper;

use DOMDocument;
use FreeSense\Firewall\Schedules\Schedules;
use FreeSense\Validation\InvalidField;

/**
 * The actions of the 1.2 shaper and limiter pages on the saved configuration, with the references of firewall rules
 * following renames and removals. The caller holds the configuration writer lock and applies the changes later.
 */
final readonly class ShaperEditor {
	public function __construct(private ShaperReferences $references) {}

	/** Add or change the shaper of one interface; its queues are kept and adjusted to a new scheduler as 1.2 did. */
	public function saveInterface(DOMDocument $document, string $interface, array $values, array $curves = []): void {
		$shapers = ShaperDocument::shapers($document);
		$current = $shapers[$interface] ?? null;
		$scheduler = $values['scheduler'] ?? '';
		$children = $current?->root->children ?? [];
		if ($current !== null && $current->scheduler() !== $scheduler) {
			$children = array_map(static fn(AltqQueue $child): AltqQueue => self::adapt($child, $scheduler), $children);
		}
		$shaper = new AltqShaper($interface, new AltqQueue($interface, array_filter($values, static fn(string $value): bool => $value !== ''), [], $children));
		$shaper->validate();
		$shapers[$interface] = $shaper;
		ShaperDocument::writeShapers($document, $shapers);
	}

	/**
	 * Add a queue below `$parent` (the interface name for a top queue), or change the queue `$original`.
	 */
	public function saveQueue(DOMDocument $document, string $interface, string $parent, string $original, AltqQueue $queue): void {
		$shapers = ShaperDocument::shapers($document);
		$shaper = $shapers[$interface] ?? throw new InvalidField('interface', 'This interface has no traffic shaper. Add it first.');
		$root = $shaper->root;
		if ($original !== '') {
			$saved = $root->find($original) ?? throw new InvalidField('newname', 'Queue not found!');
			$root = $root->replacing($original, $queue->withChildren($saved->children));
		} else {
			$above = $parent === '' || $parent === $interface ? $root : $root->find($parent);
			if ($above === null) {
				throw new InvalidField('parent', 'Could not add new queue: the parent queue does not exist.');
			}
			if ($above !== $root && !AltqShaper::nests($shaper->scheduler())) {
				throw new InvalidField('parent', $shaper->scheduler() . ' queues cannot have child queues.');
			}
			$grown = $above->withChildren([...$above->children, $queue]);
			$root = $above === $root ? $grown : $root->replacing($above->name, $grown);
		}
		$changed = new AltqShaper($interface, $root);
		$changed->validate();
		// The 1.2 editor check. Wizard trees (qInternet without borrow) predate it and stay valid.
		$above = $root->parentOf($queue->name);
		if ($queue->has('borrow') && $shaper->scheduler() === 'CBQ' && $above !== null && $above !== $root && !$above->has('borrow')) {
			throw new InvalidField('borrow', "You cannot set 'Borrow' if the parent queue also does not borrow.");
		}
		$shapers[$interface] = $changed;
		ShaperDocument::writeShapers($document, $shapers);
		if ($original !== '' && $original !== $queue->name && !self::queueExists($shapers, $original)) {
			$this->references->renameQueue($document, $original, $queue->name);
		}
	}

	/** Remove one queue with its children, or the whole shaper of an interface (`$name` empty or the interface). */
	public function removeQueue(DOMDocument $document, string $interface, string $name): void {
		$shapers = ShaperDocument::shapers($document);
		$shaper = $shapers[$interface] ?? throw new InvalidField('interface', 'This interface has no traffic shaper.');
		if ($name === '' || $name === $interface) {
			$removed = $shaper->root->names();
			unset($shapers[$interface]);
		} else {
			$queue = $shaper->root->find($name) ?? throw new InvalidField('name', 'Queue not found!');
			$removed = [$name, ...$queue->names()];
			$shapers[$interface] = new AltqShaper($interface, $shaper->root->replacing($name, null));
		}
		ShaperDocument::writeShapers($document, $shapers);
		// A name another interface still has stays usable by the rules.
		$this->references->removeQueues($document, array_values(array_filter($removed,
			static fn(string $gone): bool => !self::queueExists($shapers, $gone))));
	}

	/** 1.2 "Clone": copy the queue (and its children) to an interface that does not have it yet. */
	public function cloneQueue(DOMDocument $document, string $name, string $target): void {
		$shapers = ShaperDocument::shapers($document);
		$source = null;
		foreach ($shapers as $shaper) {
			if ($shaper->root->find($name) !== null) {
				$source = $shaper;
				break;
			}
		}
		$queue = $source?->root->find($name) ?? throw new InvalidField('name', 'Queue not found!');
		$existing = $shapers[$target] ?? null;
		if ($existing?->root->find($name) !== null) {
			throw new InvalidField('interface', 'This interface already has the queue.');
		}
		$scheduler = $existing?->scheduler() ?? $source->scheduler();
		$queue = self::adapt($queue, $scheduler);
		// Only one default queue per interface.
		if ($existing?->defaultQueue() !== null) {
			$queue = self::without($queue, 'default');
		}
		if ($existing === null) {
			$root = $source->root;
			$existing = new AltqShaper($target, new AltqQueue($target, $root->values, [], []));
		}
		// PRIQ needs a priority of its own on the interface: the lowest free one.
		if ($scheduler === 'PRIQ') {
			$taken = array_map(static fn(AltqQueue $child): string => $child->text('priority'), $existing->root->children);
			if ($queue->text('priority') === '' || in_array($queue->text('priority'), $taken, true)) {
				$free = array_find(range(1, 15), static fn(int $priority): bool => !in_array((string)$priority, $taken, true)) ?? 0;
				$queue = new AltqQueue($queue->name, array_replace($queue->values, ['priority' => (string)$free]), [], []);
			}
		}
		$above = $source->root->parentOf($name);
		$parent = $above === null || $above === $source->root ? null : $existing->root->find($above->name);
		$root = $parent === null ? $existing->root->withChildren([...$existing->root->children, $queue])
			: $existing->root->replacing($parent->name, $parent->withChildren([...$parent->children, $queue]));
		$changed = new AltqShaper($target, $root);
		$changed->validate();
		$shapers[$target] = $changed;
		ShaperDocument::writeShapers($document, $shapers);
	}

	/** 1.2 "Remove shaper": every tree, and the rules a wizard created. */
	public function resetShapers(DOMDocument $document): void {
		$names = [];
		foreach (ShaperDocument::shapers($document) as $shaper) {
			array_push($names, ...$shaper->root->names());
		}
		ShaperDocument::writeShapers($document, []);
		$this->references->removeWizardRules($document);
		$this->references->removeQueues($document, $names);
	}

	/** Add a limiter, or change the limiter `$original` keeping its number and queues. */
	public function saveLimiter(DOMDocument $document, string $original, Limiter $limiter): void {
		$limiters = ShaperDocument::limiters($document);
		if ($original !== '') {
			$saved = $limiters[$original] ?? throw new InvalidField('newname', 'Limiter not found!');
			$limiter = $limiter->withQueues($saved->queues)->withNumber($saved->number);
		} else {
			$limiter = $limiter->withNumber(self::freeNumber(array_map(static fn(Limiter $pipe): int => $pipe->number, $limiters)));
		}
		$limiter->validate();
		self::requireUniqueName($limiters, $limiter->name, $original);
		Schedules::requireNames($document, $limiter->schedules(), 'bandwidth');
		$result = [];
		foreach ($limiters as $name => $existing) {
			if ($name === $original) $result[$limiter->name] = $limiter;
			else $result[$name] = $existing;
		}
		if ($original === '') $result[$limiter->name] = $limiter;
		ShaperDocument::writeLimiters($document, $result);
		if ($original !== '' && $original !== $limiter->name) {
			$this->references->renameLimiter($document, $original, $limiter->name);
		}
	}

	/** Add or change a child queue of the limiter `$parent`. */
	public function saveLimiterQueue(DOMDocument $document, string $parent, string $original, Limiter $queue): void {
		$limiters = ShaperDocument::limiters($document);
		$pipe = $limiters[$parent] ?? throw new InvalidField('parent', 'Limiter not found!');
		$queues = $pipe->queues;
		$index = null;
		foreach ($queues as $at => $existing) {
			if ($existing->name === $original) $index = $at;
		}
		if ($original !== '' && $index === null) {
			throw new InvalidField('newname', 'Queue not found!');
		}
		if ($index === null) {
			$used = [];
			foreach ($limiters as $limiter) {
				foreach ($limiter->queues as $child) {
					$used[] = $child->number;
				}
			}
			$queue = $queue->withNumber(self::freeNumber($used));
		} else {
			$queue = $queue->withNumber($queues[$index]->number);
		}
		$queue->validate();
		self::requireUniqueName($limiters, $queue->name, $original);
		if ($index === null) $queues[] = $queue;
		else $queues[$index] = $queue;
		$updated = $pipe->withQueues($queues);
		$updated->validate();
		$limiters[$parent] = $updated;
		ShaperDocument::writeLimiters($document, $limiters);
		if ($original !== '' && $original !== $queue->name) {
			$this->references->renameLimiter($document, $original, $queue->name);
		}
	}

	/** Remove a limiter with its queues, or one queue. */
	public function removeLimiter(DOMDocument $document, string $name): void {
		$limiters = ShaperDocument::limiters($document);
		$removed = [];
		if (isset($limiters[$name])) {
			$removed = [$name, ...array_map(static fn(Limiter $queue): string => $queue->name, $limiters[$name]->queues)];
			unset($limiters[$name]);
		} else {
			foreach ($limiters as $parent => $pipe) {
				$queues = array_values(array_filter($pipe->queues, static fn(Limiter $queue): bool => $queue->name !== $name));
				if (count($queues) !== count($pipe->queues)) {
					$limiters[$parent] = $pipe->withQueues($queues);
					$removed = [$name];
				}
			}
		}
		if ($removed === []) {
			throw new InvalidField('name', 'Limiter not found!');
		}
		ShaperDocument::writeLimiters($document, $limiters);
		$this->references->removeLimiters($document, $removed);
	}

	public function resetLimiters(DOMDocument $document): void {
		$names = [];
		foreach (ShaperDocument::limiters($document) as $pipe) {
			array_push($names, $pipe->name, ...array_map(static fn(Limiter $queue): string => $queue->name, $pipe->queues));
		}
		ShaperDocument::writeLimiters($document, []);
		$this->references->removeLimiters($document, $names);
	}

	/** @param list<int> $used the lowest free number of a pipe or queue, below the captive portal's range */
	public static function freeNumber(array $used): int {
		$taken = array_flip($used);
		for ($number = 1; $number <= Limiter::MAX_NUMBER; $number++) {
			if (!isset($taken[$number])) return $number;
		}
		throw new InvalidField('newname', 'No limiter number is free.');
	}

	/** @param array<string,Limiter> $limiters */
	private static function requireUniqueName(array $limiters, string $name, string $original): void {
		if ($name === $original) return;
		foreach ($limiters as $pipe) {
			if ($pipe->name === $name || array_any($pipe->queues, static fn(Limiter $queue): bool => $queue->name === $name)) {
				throw new InvalidField('newname', 'Limiters and child queues cannot have the same name.');
			}
		}
	}

	/** Remove what a queue of another scheduler cannot have (1.2 `clean_child_queues`). */
	private static function adapt(AltqQueue $queue, string $scheduler): AltqQueue {
		$drop = match ($scheduler) {
			'HFSC' => ['borrow', 'hogs', 'buckets', 'priority'], 'PRIQ' => ['borrow', 'bandwidth', 'bandwidthtype', 'hogs', 'buckets'],
			'FAIRQ' => ['borrow'], default => ['hogs', 'buckets'],
		};
		return new AltqQueue($queue->name, array_diff_key($queue->values, array_flip($drop)), $scheduler === 'HFSC' ? $queue->curves : [],
			array_map(static fn(AltqQueue $child): AltqQueue => self::adapt($child, $scheduler), $queue->children));
	}

	private static function without(AltqQueue $queue, string $field): AltqQueue {
		return new AltqQueue($queue->name, array_diff_key($queue->values, [$field => true]), $queue->curves,
			array_map(static fn(AltqQueue $child): AltqQueue => self::without($child, $field), $queue->children));
	}

	/** @param array<string,AltqShaper> $shapers */
	private static function queueExists(array $shapers, string $name): bool {
		return array_any($shapers, static fn(AltqShaper $shaper): bool => $shaper->root->find($name) !== null);
	}
}
