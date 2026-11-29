<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Shaper;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** The queue and limiter names that firewall rules refer to: checked on every rule save, followed on renames and removals. */
final readonly class ShaperReferences {
	public function __construct(private ConfigurationStore $store) {}

	/**
	 * Every rule that names a queue or limiter must name an existing one, and its In and Out limiters must be of one kind.
	 * @param list<array<string,mixed>> $rules
	 * @param array<string,array<string,mixed>> $existing saved rules by id: an unchanged reference is not checked again
	 */
	public static function requireValid(DOMDocument $document, array $rules, array $existing = []): void {
		$queues = $limiters = null;
		foreach ($rules as $number => $rule) {
			$names = RuleShaping::names($rule);
			$saved = $existing[$rule['id'] ?? ''] ?? null;
			if ($names === [] || ($saved !== null && RuleShaping::names($saved) === $names)) continue;
			$label = 'Rule ' . ($number + 1);
			foreach (['defaultqueue' => 'queue', 'ackqueue' => 'acknowledge queue'] as $field => $what) {
				if (!isset($names[$field])) continue;
				$queues ??= self::queueNames($document);
				if (!isset($queues[$names[$field]])) {
					throw new InvalidArgumentException("$label: the $what \"{$names[$field]}\" does not exist.");
				}
			}
			if (!isset($names['dnpipe']) && !isset($names['pdnpipe'])) continue;
			$limiters ??= self::limiterKinds($document);
			$kinds = [];
			foreach (['dnpipe' => 'In', 'pdnpipe' => 'Out'] as $field => $direction) {
				if (!isset($names[$field])) continue;
				$kinds[$field] = $limiters[$names[$field]]
					?? throw new InvalidArgumentException("$label: the $direction limiter \"{$names[$field]}\" does not exist.");
			}
			if (count($kinds) === 2 && $kinds['dnpipe'] !== $kinds['pdnpipe']) {
				throw new InvalidArgumentException("$label: a queue and a virtual interface cannot be selected for In and Out. Both must be of the same type.");
			}
		}
	}

	/** @return array<string,true> every queue name of any interface */
	public static function queueNames(DOMDocument $document): array {
		$names = [];
		foreach (ShaperDocument::shapers($document) as $shaper) {
			foreach ($shaper->root->names() as $name) {
				$names[$name] = true;
			}
		}
		return $names;
	}

	/** @return array<string,'pipe'|'queue'> every limiter and limiter queue name */
	public static function limiterKinds(DOMDocument $document): array {
		$kinds = [];
		foreach (ShaperDocument::limiters($document) as $pipe) {
			$kinds[$pipe->name] = 'pipe';
			foreach ($pipe->queues as $queue) {
				$kinds[$queue->name] = 'queue';
			}
		}
		return $kinds;
	}

	public function renameQueue(DOMDocument $document, string $from, string $to): void {
		$this->rewrite($document, ['defaultqueue', 'ackqueue'], [$from => $to]);
	}

	public function renameLimiter(DOMDocument $document, string $from, string $to): void {
		$this->rewrite($document, ['dnpipe', 'pdnpipe'], [$from => $to]);
	}

	/** 1.2: a removed queue leaves the rules; the acknowledge queue goes with its queue. @param list<string> $names */
	public function removeQueues(DOMDocument $document, array $names): void {
		if ($names === []) return;
		$gone = array_fill_keys($names, true);
		$this->edit($document, static function (array $rule) use ($gone): array {
			if (isset($gone[$rule['defaultqueue'] ?? ''])) unset($rule['defaultqueue'], $rule['ackqueue']);
			if (isset($gone[$rule['ackqueue'] ?? ''])) unset($rule['ackqueue']);
			return $rule;
		});
	}

	/** @param list<string> $names */
	public function removeLimiters(DOMDocument $document, array $names): void {
		if ($names === []) return;
		$gone = array_fill_keys($names, true);
		$this->edit($document, static function (array $rule) use ($gone): array {
			if (isset($gone[$rule['dnpipe'] ?? ''])) unset($rule['dnpipe'], $rule['pdnpipe']);
			if (isset($gone[$rule['pdnpipe'] ?? ''])) unset($rule['pdnpipe']);
			return $rule;
		});
	}

	public function removeWizardRules(DOMDocument $document): void {
		StoredPolicy::editDocument($this->store, $document,
			static fn(array $rules): array => array_values(array_filter($rules, static fn(array $rule): bool => !($rule['wizard'] ?? false))));
	}

	/** @param list<string> $fields @param array<string,string> $names old name to new name */
	private function rewrite(DOMDocument $document, array $fields, array $names): void {
		$this->edit($document, static function (array $rule) use ($fields, $names): array {
			foreach ($fields as $field) {
				if (isset($names[$rule[$field] ?? ''])) $rule[$field] = $names[$rule[$field]];
			}
			return $rule;
		});
	}

	private function edit(DOMDocument $document, callable $change): void {
		StoredPolicy::editDocument($this->store, $document, static function (array $rules) use ($change): array {
			$result = [];
			foreach ($rules as $rule) {
				$next = $change($rule);
				// Clearing a field must survive the "an omitted field keeps the saved one" rule of the policy.
				foreach (RuleShaping::FIELDS as $field) {
					if (isset($rule[$field]) && !isset($next[$field])) $next[$field] = '';
				}
				$result[] = $next;
			}
			return $result;
		});
	}
}
