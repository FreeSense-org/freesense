<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Shaper;

use DOMDocument;

/**
 * The PF queue statements of the saved shapers. An interface that cannot be shaped is left out with a reason, as 1.2 did
 * (no device, no ALTQ driver, no default queue). Disabled queues are left out with their children.
 */
final class AltqCompiler {
	/** @var list<string> */
	private array $lines = [];
	/** @var list<array{string,string}> device and queue name of every declared queue; the interface itself has no name */
	private array $queues = [];
	/** @var array<string,true> */
	private array $names = [];
	/** @var array<string,string> role => why its shaper is not loaded */
	private array $skipped = [];

	/** @param array<string,AltqShaper> $shapers */
	public static function compile(DOMDocument $document, array $shapers): self {
		$result = new self();
		$hypervisor = AltqCapability::hypervisorAltq($document);
		foreach ($shapers as $role => $shaper) {
			if (!$shaper->root->enabled()) {
				$result->skipped[$role] = 'disabled';
				continue;
			}
			$shaper->validate();
			$device = AltqCapability::device($document, $role);
			if ($device === null) {
				$result->skipped[$role] = 'unassigned';
			} elseif (!AltqCapability::capable($device, $hypervisor)) {
				$result->skipped[$role] = 'unsupported';
			} elseif ($shaper->scheduler() !== 'CODELQ' && $shaper->defaultQueue() === null) {
				$result->skipped[$role] = 'no-default';
			} else {
				$result->render($shaper, $device);
			}
		}
		return $result;
	}

	/** @return list<string> */
	public function lines(): array {
		return $this->lines;
	}

	/** @return list<array{string,string}> */
	public function queues(): array {
		return $this->queues;
	}

	/** @return list<string> the queue names rules may use */
	public function names(): array {
		$names = array_map(strval(...), array_keys($this->names));
		sort($names, SORT_STRING);
		return $names;
	}

	/** @return array<string,string> */
	public function skipped(): array {
		return $this->skipped;
	}

	private function render(AltqShaper $shaper, string $device): void {
		$root = $shaper->root;
		$scheduler = $shaper->scheduler();
		$line = "altq on $device " . strtolower($scheduler);
		if ($scheduler === 'CODELQ') {
			if ($root->has('qlimit')) $line .= " ( qlimit {$root->text('qlimit')} )";
		} elseif ($root->has('qlimit')) {
			$line .= " qlimit {$root->text('qlimit')}";
		}
		$line .= " bandwidth {$root->text('bandwidth')}{$root->text('bandwidthtype')}";
		if ($root->has('tbrconfig')) $line .= " tbrsize {$root->text('tbrconfig')}";
		$children = self::enabled($root);
		$line .= ' queue';
		if ($children !== []) $line .= ' { ' . implode(', ', array_column($children, 'name')) . ' }';
		$this->lines[] = $line;
		$this->queues[] = [$device, ''];
		foreach ($children as $child) {
			$this->queue($child, $scheduler, $device);
		}
	}

	private function queue(AltqQueue $queue, string $scheduler, string $device): void {
		$this->names[$queue->name] = true;
		$this->queues[] = [$device, $queue->name];
		$line = "queue {$queue->name} on $device";
		if ($scheduler !== 'PRIQ' && $queue->has('bandwidth') && $queue->has('bandwidthtype')) {
			$line .= " bandwidth {$queue->text('bandwidth')}{$queue->text('bandwidthtype')}";
		}
		if ($scheduler !== 'HFSC' && $queue->text('priority') !== '') $line .= " priority {$queue->text('priority')}";
		if ($queue->has('qlimit')) $line .= " qlimit {$queue->text('qlimit')}";
		$options = [];
		foreach (['red', 'rio', 'ecn', 'codel', 'default'] as $flag) {
			if ($queue->has($flag)) $options[] = $flag;
		}
		if ($scheduler === 'CBQ' && $queue->has('borrow')) $options[] = 'borrow';
		if ($scheduler === 'FAIRQ') {
			if ($queue->has('buckets')) $options[] = "buckets {$queue->text('buckets')}";
			if ($queue->has('hogs')) $options[] = "hogs {$queue->text('hogs')}";
		}
		foreach (['realtime', 'linkshare', 'upperlimit'] as $curve) {
			if (!isset($queue->curves[$curve])) continue;
			['m1' => $m1, 'd' => $d, 'm2' => $m2] = $queue->curves[$curve];
			$options[] = $m1 !== '' && $d !== '' ? "$curve ($m1, $d, $m2)" : "$curve $m2";
		}
		if ($options !== []) $line .= ' ' . strtolower($scheduler) . ' ( ' . implode(', ', $options) . ' )';
		$children = self::enabled($queue);
		if ($children !== []) $line .= ' { ' . implode(', ', array_column($children, 'name')) . ' }';
		$this->lines[] = $line;
		foreach ($children as $child) {
			$this->queue($child, $scheduler, $device);
		}
	}

	/** @return list<AltqQueue> */
	private static function enabled(AltqQueue $queue): array {
		return array_values(array_filter($queue->children, static fn(AltqQueue $child): bool => $child->enabled()));
	}
}
