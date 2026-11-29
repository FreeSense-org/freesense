<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use DOMElement;
use FreeSense\Firewall\Shaper\AltqShaper;
use FreeSense\Firewall\Shaper\Limiter;
use FreeSense\Firewall\Shaper\ShaperDocument;
use FreeSense\Firewall\Shaper\ShaperEditor;
use InvalidArgumentException;

/**
 * `shaper` (ALTQ) and `dnshaper` (limiters) keep their 1.2 element names. Each tree and limiter is checked as the 2.0 pages
 * check it; what does not pass is listed. Leaving shaping out never lets more traffic through, only faster.
 */
final class ShaperConverter implements SectionConverter {
	public function sections(): array {
		return ['shaper', 'dnshaper'];
	}

	public function convert(ImportContext $context): void {
		$this->queues($context);
		$this->limiters($context);
	}

	private function queues(ImportContext $context): void {
		$shapers = [];
		foreach ($context->entries('shaper/queue') as $node) {
			$role = ImportContext::text($node, 'interface');
			if ($role === '') continue;
			$name = $context->interfaceName($role);
			try {
				$shaper = new AltqShaper($role, ShaperDocument::queue($node, $role, 0));
				$shaper->validate();
				if (isset($shapers[$role])) {
					throw new InvalidArgumentException('The interface has two shaper trees.');
				}
				$shapers[$role] = $shaper;
				if ($shaper->root->enabled() && $shaper->scheduler() !== 'CODELQ' && $shaper->defaultQueue() === null) {
					$context->note("The traffic shaper of $name has no default queue: as in 1.2 its queues are not loaded.");
				}
			} catch (InvalidArgumentException $error) {
				$context->lost(ImportContext::FEATURE, "The traffic shaper of $name is not imported: " . rtrim($error->getMessage(), '.') . '.');
			}
		}
		ShaperDocument::writeShapers($context->target, $shapers);
	}

	private function limiters(ImportContext $context): void {
		$limiters = [];
		$names = [];
		$numbers = ['pipe' => [], 'queue' => []];
		foreach ($context->entries('dnshaper/queue') as $node) {
			if (ImportContext::text($node, 'name') === '') continue;
			$pipe = ShaperDocument::limiter($node, true);
			$queues = $pipe->queues;
			$pipe = $pipe->withQueues([]);
			$label = 'Limiter "' . ImportContext::plain($pipe->name, 40) . '"';
			$pipe = $this->usable($context, $pipe, $label, $names, $numbers['pipe']);
			if ($pipe === null) continue;
			$kept = [];
			foreach ($queues as $queue) {
				$queue = $this->usable($context, $queue, 'Limiter queue "' . ImportContext::plain($queue->name, 40) . '"', $names, $numbers['queue']);
				if ($queue !== null) $kept[] = $queue;
			}
			$limiters[$pipe->name] = $pipe->withQueues($kept);
		}
		ShaperDocument::writeLimiters($context->target, $limiters);
	}

	/**
	 * The limiter with a free number outside the captive portal's range, or null when 2.0 cannot hold it.
	 * @param array<string,true> $names @param list<int> $numbers
	 */
	private function usable(ImportContext $context, Limiter $limiter, string $label, array &$names, array &$numbers): ?Limiter {
		if ($limiter->number < 1 || $limiter->number > Limiter::MAX_NUMBER || in_array($limiter->number, $numbers, true)) {
			$limiter = $limiter->withNumber(ShaperEditor::freeNumber($numbers));
		}
		try {
			$limiter->validate();
			if (isset($names[$limiter->name])) {
				throw new InvalidArgumentException('Its name is used twice.');
			}
			foreach ($limiter->schedules() as $schedule) {
				if (!isset($context->schedules[$schedule])) {
					throw new InvalidArgumentException("Its bandwidth schedule \"$schedule\" was not imported.");
				}
			}
		} catch (InvalidArgumentException $error) {
			$context->lost(ImportContext::FEATURE, "$label is not imported: " . rtrim($error->getMessage(), '.') . '.');
			return null;
		}
		$names[$limiter->name] = true;
		$numbers[] = $limiter->number;
		return $limiter;
	}
}
