<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Shaper;

use DOMDocument;
use InvalidArgumentException;

/**
 * The traffic shaper of one compiled firewall generation: the PF queue statements, the dummynet limiters and the names
 * rules may refer to. It is part of the journaled compiler input, so boot, rollback and schedule switches replay it. A
 * limiter bandwidth with a schedule is chosen from the schedules that are open in the generation (1.2).
 */
final readonly class ShaperPolicy {
	private const string ALTQ_LINE = '/\A(?:altq on|queue) [A-Za-z0-9 _.,(){}%-]{1,4000}\z/D';
	private const string TOKENS = '#\A[A-Za-z0-9._/+-]{1,40}(?: [A-Za-z0-9._/+-]{1,40}){0,63}\z#D';

	/**
	 * @param list<string> $altq the statements
	 * @param list<array{string,string}> $queues device and name of every declared queue
	 * @param list<string> $names queue names rules may use
	 * @param list<array{kind:string,name:string,number:int,pipe:int,bandwidth:list<array{string,string}>,config:string,sched:string,slots:int}> $limiters
	 */
	private function __construct(public array $altq, public array $queues, public array $names, public array $limiters) {}

	public static function fromDocument(DOMDocument $document): ?self {
		$compiled = AltqCompiler::compile($document, ShaperDocument::shapers($document));
		$limiters = [];
		foreach (ShaperDocument::limiters($document) as $pipe) {
			if (!$pipe->enabled()) continue;
			$pipe->validate();
			$bandwidth = [];
			foreach ($pipe->bandwidth as $entry) {
				$rate = 'bw ' . $entry['bw'] . $entry['bwscale'] . ((int)$entry['burst'] > 0 ? ' burst ' . $entry['burst'] : '');
				$bandwidth[] = [$rate, $entry['bwsched']];
			}
			$limiters[] = ['kind' => 'pipe', 'name' => $pipe->name, 'number' => $pipe->number, 'pipe' => $pipe->number,
				'bandwidth' => $bandwidth, 'config' => self::pipeOptions($pipe), 'sched' => self::scheduler($pipe), 'slots' => (int)$pipe->text('qlimit')];
			foreach ($pipe->queues as $queue) {
				if (!$queue->enabled()) continue;
				$limiters[] = ['kind' => 'queue', 'name' => $queue->name, 'number' => $queue->number, 'pipe' => $pipe->number,
					'bandwidth' => [], 'config' => self::queueOptions($queue), 'sched' => '', 'slots' => (int)$queue->text('qlimit')];
			}
		}
		return $compiled->lines() === [] && $limiters === [] ? null
			: new self($compiled->lines(), $compiled->queues(), $compiled->names(), $limiters);
	}

	/** @return list<string> the schedules of the limiter bandwidth entries, in name order */
	public function schedules(): array {
		$names = [];
		foreach ($this->limiters as $limiter) {
			foreach ($limiter['bandwidth'] as [, $schedule]) {
				if ($schedule !== 'none') $names[$schedule] = true;
			}
		}
		ksort($names, SORT_STRING);
		return array_map(strval(...), array_keys($names));
	}

	/** The PF queue statements, one per line. */
	public function altq(): string {
		return $this->altq === [] ? '' : implode("\n", $this->altq) . "\n";
	}

	/** Bind the limiters into the reviewed text: they are not PF text, and a change must still be a change to apply. */
	public function comment(array $open): string {
		return '# FreeSense shaper ' . hash('sha256', json_encode([$this->commands($open), $this->queues], JSON_THROW_ON_ERROR)) . "\n";
	}

	/** The PF words of one rule: its queues and its limiters. Names the generation does not shape add nothing (1.2). */
	public function clause(?RuleShaping $rule): string {
		if ($rule === null) return '';
		$text = '';
		if ($rule->queue !== null && in_array($rule->queue, $this->names, true)) {
			$ack = $rule->ackQueue !== null && in_array($rule->ackQueue, $this->names, true) ? ", {$rule->ackQueue}" : '';
			$text .= " queue ({$rule->queue}$ack)";
		}
		$numbers = [];
		foreach ($this->limiters as $limiter) {
			$numbers[$limiter['name']] = [$limiter['kind'], $limiter['number']];
		}
		if ($rule->in !== null && isset($numbers[$rule->in])) {
			[$kind, $number] = $numbers[$rule->in];
			$out = $rule->out !== null && ($numbers[$rule->out][0] ?? null) === $kind ? ', ' . $numbers[$rule->out][1] : '';
			$text .= ' ' . ($kind === 'pipe' ? 'dnpipe' : 'dnqueue') . " ($number$out)";
		}
		return $text;
	}

	/**
	 * The dnctl commands of this generation in the given schedule phase, as argument lists.
	 * @param list<string> $open
	 * @return list<list<string>>
	 */
	public function commands(array $open): array {
		$commands = [];
		foreach ($this->limiters as $limiter) {
			$number = (string)$limiter['number'];
			$words = static fn(string $text): array => $text === '' ? [] : explode(' ', $text);
			if ($limiter['kind'] === 'queue') {
				$commands[] = ['queue', $number, 'config', 'pipe', (string)$limiter['pipe'], ...$words($limiter['config'])];
				continue;
			}
			// The first entry that applies now; none applying leaves the pipe unlimited, as 1.2 did.
			$rate = 'bw 0';
			foreach ($limiter['bandwidth'] as [$text, $schedule]) {
				if ($schedule === 'none' || in_array($schedule, $open, true)) {
					$rate = $text;
					break;
				}
			}
			$commands[] = ['pipe', $number, 'config', ...$words($rate), ...$words($limiter['config'])];
			$commands[] = ['sched', $number, 'config', 'pipe', $number, ...$words($limiter['sched'])];
		}
		return $commands;
	}

	/** The most queue slots any limiter asks for; dummynet refuses more than its limit. */
	public function slotLimit(): int {
		return max([100, ...array_column($this->limiters, 'slots')]);
	}

	/** @return array{altq:list<string>,queues:list<array{string,string}>,names:list<string>,limiters:list<array<string,mixed>>} */
	public function input(): array {
		return ['altq' => $this->altq, 'queues' => $this->queues, 'names' => $this->names, 'limiters' => $this->limiters];
	}

	/** Journal input is checked on its own, independently of the current configuration. */
	public static function fromInput(mixed $input): self {
		$invalid = new InvalidArgumentException('Invalid confirmed traffic shaper.');
		if (!is_array($input) || array_keys($input) !== ['altq', 'queues', 'names', 'limiters']
			|| array_any($input, static fn(mixed $list): bool => !is_array($list) || !array_is_list($list))
			|| ($input['altq'] === [] && $input['limiters'] === []) || count($input['altq']) > 2048 || count($input['limiters']) > 2048) {
			throw $invalid;
		}
		foreach ($input['altq'] as $line) {
			if (!is_string($line) || preg_match(self::ALTQ_LINE, $line) !== 1) throw $invalid;
		}
		foreach ($input['queues'] as $queue) {
			if (!is_array($queue) || array_keys($queue) !== [0, 1] || !is_string($queue[0]) || !is_string($queue[1])
				|| ($queue[1] !== '' && preg_match(AltqShaper::NAME, $queue[1]) !== 1)) throw $invalid;
		}
		foreach ($input['names'] as $name) {
			if (!is_string($name) || preg_match(AltqShaper::NAME, $name) !== 1) throw $invalid;
		}
		foreach ($input['limiters'] as $limiter) {
			if (!is_array($limiter) || array_keys($limiter) !== ['kind', 'name', 'number', 'pipe', 'bandwidth', 'config', 'sched', 'slots']
				|| !in_array($limiter['kind'], ['pipe', 'queue'], true) || !is_string($limiter['name'])
				|| preg_match(Limiter::NAME, $limiter['name']) !== 1 || !is_int($limiter['slots']) || !is_array($limiter['bandwidth'])
				|| array_any([$limiter['number'], $limiter['pipe']], static fn(mixed $n): bool => !is_int($n) || $n < 1 || $n > Limiter::MAX_NUMBER)) {
				throw $invalid;
			}
			foreach ([$limiter['config'], $limiter['sched']] as $text) {
				if (!is_string($text) || ($text !== '' && preg_match(self::TOKENS, $text) !== 1)) throw $invalid;
			}
			foreach ($limiter['bandwidth'] as $entry) {
				if (!is_array($entry) || array_keys($entry) !== [0, 1] || !is_string($entry[0]) || preg_match(self::TOKENS, $entry[0]) !== 1
					|| !is_string($entry[1])) throw $invalid;
			}
		}
		return new self($input['altq'], $input['queues'], $input['names'], $input['limiters']);
	}

	private static function pipeOptions(Limiter $pipe): string {
		$words = [];
		if ($pipe->text('qlimit') !== '') $words[] = 'queue ' . $pipe->text('qlimit');
		if ((float)$pipe->text('plr') > 0) $words[] = 'plr ' . $pipe->text('plr');
		if ($pipe->text('buckets') !== '') $words[] = 'buckets ' . $pipe->text('buckets');
		if ((int)$pipe->text('delay') > 0) $words[] = 'delay ' . $pipe->text('delay');
		array_push($words, ...self::mask($pipe), ...self::algorithm($pipe, DummynetCatalog::queueManagement()[$pipe->aqm()], $pipe->aqm(), true));
		return implode(' ', $words);
	}

	private static function queueOptions(Limiter $queue): string {
		$words = [];
		foreach (['qlimit' => 'queue', 'weight' => 'weight', 'buckets' => 'buckets'] as $field => $word) {
			if ($queue->text($field) !== '') $words[] = $word . ' ' . $queue->text($field);
		}
		if ((float)$queue->text('plr') > 0) $words[] = 'plr ' . $queue->text('plr');
		array_push($words, ...self::mask($queue), ...self::algorithm($queue, DummynetCatalog::queueManagement()[$queue->aqm()], $queue->aqm(), true));
		return implode(' ', $words);
	}

	private static function scheduler(Limiter $pipe): string {
		$words = self::mask($pipe);
		array_push($words, ...self::algorithm($pipe, DummynetCatalog::schedulers()[$pipe->scheduler()], $pipe->scheduler(), false));
		return implode(' ', $words);
	}

	/** @return list<string> */
	private static function mask(Limiter $limiter): array {
		$side = match ($limiter->text('mask')) { 'srcaddress' => 'src', 'dstaddress' => 'dst', default => null };
		if ($side === null) return [];
		$bits = (int)($limiter->text('maskbits') ?: 32);
		return ["mask $side-ip6 /" . ($limiter->text('maskbitsv6') ?: '128') . sprintf(' %s-ip 0x%08x', $side, (0xffffffff << (32 - $bits)) & 0xffffffff)];
	}

	/** @return list<string> the dnctl words of a queue management algorithm or scheduler with its parameters and switches */
	private static function algorithm(Limiter $limiter, array $entry, string $name, bool $queueManagement): array {
		$values = [];
		foreach ($entry['parameters'] as $parameter => $default) {
			$values[] = $limiter->text(DummynetCatalog::element($name, (string)$parameter)) ?: $default;
		}
		$words = [vsprintf($entry['format'], $values)];
		$on = static fn(string $switch): bool => $limiter->text($switch) !== '';
		$offers = static fn(string $switch): bool => in_array($switch, $entry['switches'], true);
		if ($offers('ecn')) {
			if ($on('ecn')) $words[] = 'ecn';
			elseif (!$queueManagement || !in_array($name, ['red', 'gred'], true)) $words[] = 'noecn';
		}
		if ($offers('pie_onoff') && $on('pie_onoff')) $words[] = 'onoff';
		foreach (['pie_capdrop' => ['capdrop', 'nocapdrop'], 'pie_qdelay' => ['ts', 'dre'], 'pie_pderand' => ['derand', 'noderand']] as $switch => [$yes, $no]) {
			if ($offers($switch)) $words[] = $on($switch) ? $yes : $no;
		}
		return $words;
	}
}
