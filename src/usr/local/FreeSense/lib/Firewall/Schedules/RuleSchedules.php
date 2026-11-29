<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Schedules;

use DateTimeInterface;
use DOMDocument;
use FreeSense\Firewall\PolicyRule;
use InvalidArgumentException;

/**
 * The schedules of one compiled policy: the approved time ranges of every schedule its enabled rules name, and which of
 * them are open in this generation. Rules of a closed schedule are not loaded (1.2 `filter_generate_user_rule`). The time
 * switch recompiles the approved input with another open set; it never reads the saved draft.
 */
final readonly class RuleSchedules {
	/**
	 * @param array<string,list<array<string,string>>> $definitions by schedule name, in name order
	 * @param list<string> $open the names whose rules are loaded, in name order
	 * @param bool $restricts transient: this generation only withdraws permissions from the running one
	 */
	private function __construct(public array $definitions, public array $open, public bool $restricts = false) {}

	/**
	 * @param list<PolicyRule> $rules the validated enabled rules
	 * @param list<string> $also schedules something else of the policy follows: limiter bandwidths
	 */
	public static function forRules(DOMDocument $document, array $rules, DateTimeInterface $local, array $also = []): ?self {
		$names = self::names($rules, $also);
		if ($names === []) return null;
		$entries = Schedules::entries($document);
		$definitions = [];
		foreach ($names as $name) {
			$definitions[$name] = ($entries[$name] ?? throw new InvalidArgumentException("The schedule \"$name\" of a rule or limiter does not exist."))->definition();
		}
		return new self($definitions, self::openAt($definitions, $local));
	}

	/** @param list<PolicyRule> $rules @param list<string> $also @return list<string> */
	public static function names(array $rules, array $also = []): array {
		$names = array_fill_keys($also, true);
		foreach ($rules as $rule) {
			if ($rule->schedule !== null) $names[$rule->schedule] = true;
		}
		ksort($names, SORT_STRING);
		return array_map(strval(...), array_keys($names));
	}

	/** The same approved schedules at another time; this object when nothing switches. */
	public function at(DateTimeInterface $local): self {
		$open = self::openAt($this->definitions, $local);
		return $open === $this->open ? $this : new self($this->definitions, $open);
	}

	/** The open set of another generation of the same approval, to compare two policies regardless of the time. */
	public function withOpenOf(self $other): self {
		return $this->definitions === $other->definitions ? new self($this->definitions, $other->open) : $this;
	}

	public function restricting(): self {
		return new self($this->definitions, $this->open, true);
	}

	/** @return array<string,true> */
	public function closed(): array {
		return array_fill_keys(array_diff(array_keys($this->definitions), $this->open), true);
	}

	/**
	 * Whether this generation lets through something `$other` does not: a pass rule loaded here and not there, or a block
	 * rule loaded there and not here. A match rule only tags, so any difference counts.
	 * @param list<PolicyRule> $rules
	 */
	public function permitsMoreThan(self $other, array $rules): bool {
		$here = array_fill_keys($this->open, true);
		$there = array_fill_keys($other->open, true);
		return array_any($rules, static function (PolicyRule $rule) use ($here, $there): bool {
			if ($rule->schedule === null) return false;
			$loadedHere = isset($here[$rule->schedule]);
			$loadedThere = isset($there[$rule->schedule]);
			return $loadedHere !== $loadedThere && match ($rule->action) { 'pass' => $loadedHere, 'match' => true, default => $loadedThere };
		});
	}

	/** The PF label that every state of a scheduled pass rule carries. */
	public static function label(string $name): string {
		return 'fs_sched_' . substr(hash('sha256', "freesense-schedule\0" . $name), 0, 16);
	}

	/** @param list<PolicyRule> $rules @return list<string> labels of closed pass rules: their states must not live on */
	public function expiredLabels(array $rules): array {
		$closed = $this->closed();
		$labels = [];
		foreach ($rules as $rule) {
			if ($rule->schedule !== null && $rule->action === 'pass' && isset($closed[$rule->schedule])) {
				$labels[self::label($rule->schedule)] = true;
			}
		}
		return array_keys($labels);
	}

	/** Bind the approved time ranges into the reviewed text: an edited schedule is a change to apply. */
	public function comment(): string {
		return '# FreeSense schedules ' . hash('sha256', json_encode($this->definitions, JSON_THROW_ON_ERROR)) . "\n";
	}

	public function input(): array {
		return ['definitions' => $this->definitions, 'open' => $this->open];
	}

	/** Journal input is checked on its own, independently of the current configuration. */
	public static function fromInput(mixed $input): self {
		if (!is_array($input) || array_keys($input) !== ['definitions', 'open'] || !is_array($input['definitions'])
			|| $input['definitions'] === [] || count($input['definitions']) > Schedules::MAX || !is_array($input['open'])) {
			throw new InvalidArgumentException('Invalid confirmed schedules.');
		}
		$prior = '';
		foreach ($input['definitions'] as $name => $ranges) {
			if (!Schedule::validName($name) || strcmp($prior, $name) >= 0 || !is_array($ranges)
				|| Schedule::of($name, '', '', $ranges)->definition() !== $ranges) {
				throw new InvalidArgumentException('Invalid confirmed schedules.');
			}
			$prior = $name;
		}
		if (array_values(array_intersect(array_keys($input['definitions']), $input['open'])) !== $input['open']) {
			throw new InvalidArgumentException('Invalid confirmed schedule phase.');
		}
		return new self($input['definitions'], $input['open']);
	}

	/** @return list<string> */
	private static function openAt(array $definitions, DateTimeInterface $local): array {
		$open = [];
		foreach ($definitions as $name => $ranges) {
			if (Schedule::of((string)$name, '', '', $ranges)->activeAt($local)) $open[] = (string)$name;
		}
		return $open;
	}
}
