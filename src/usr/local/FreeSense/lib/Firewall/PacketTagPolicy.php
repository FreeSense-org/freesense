<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use FreeSense\Firewall\Activation\FsFilterSyntax;
use InvalidArgumentException;

/** Compile two independent properties into PF's single tag. Only ingress passes can create forwarding authority. */
final class PacketTagPolicy {
	private const string EMPTY = 'FS_T_NONE';
	public const string FLOATING = 'FS_FLOAT_PASS';
	/** The floating proof of rules without state. */
	public const string FLOATING_STATELESS = 'FS_FLOAT_PASS_NOSTATE';
	private array $known = [];
	private int $bytes = 0;

	private function __construct(private readonly array $marks, private readonly array $proofs) {}

	public static function forRules(array $rules, array $redirects = []): ?self {
		$names = [];
		$floating = $stateless = false;
		foreach ($rules as $rule) {
			if ($rule->tags?->set !== null) { $names[$rule->tags->set] = true; }
			if ($rule->tags?->match !== null) { $names[$rule->tags->match] = true; }
			$permits = $rule->floating !== null && $rule->floating->direction !== 'out' && $rule->action === 'pass';
			$floating = $floating || ($permits && !$rule->options?->stateless());
			$stateless = $stateless || ($permits && $rule->options?->stateless());
		}
		if (!$names) { return null; }
		ksort($names, SORT_STRING);
		$program = new self([null, ...array_keys($names)], [null, ...($floating ? [self::FLOATING] : []),
			...($stateless ? [self::FLOATING_STATELESS] : []), ...$redirects]);
		foreach ($program->proofs as $proof) {
			foreach ($program->marks as $mark) {
				$program->symbol($proof, $mark);
			}
		}
		return $program;
	}

	/** Unprivileged classifications keep their public names. Internal pairs use a domain-separated hash. */
	private function symbol(?string $proof, ?string $mark): string {
		$symbol = $proof === null ? ($mark ?? self::EMPTY) : ($mark === null ? $proof
			: 'FS_T_' . substr(hash('sha256', "$proof\0$mark"), 0, 28));
		$this->known[$symbol] = true;
		return $symbol;
	}

	/** BINAT stops the translation walk. Preserve a recognized mark or initialize the first matching packet. */
	public function translationVariants(): array {
		$names = array_keys($this->known);
		sort($names, SORT_STRING);
		$variants = [];
		foreach ($names as $symbol) {
			if ($symbol !== self::EMPTY) $variants[] = ' tagged "' . $symbol . '"';
		}
		$variants[] = ' tag ' . self::EMPTY;
		return $variants;
	}

	/** No-translation rules use first-match semantics. Existing NAT and redirect decisions still run normally. */
	public function guardCount(): int {
		return count($this->known) * 2;
	}

	public function guards(): string {
		$known = array_keys($this->known);
		sort($known, SORT_STRING);
		$lines = '';
		foreach (['inet', 'inet6'] as $family) {
			foreach ($known as $name) {
				if ($name !== self::EMPTY) {
					$lines .= "no binat $family from any to any tagged \"$name\"\n";
				}
			}
			$lines .= "no binat $family from any to any tag " . self::EMPTY . "\n";
		}
		return $lines;
	}

	/** Return per-classification guards for an independently authorized redirect or forwarding baseline. */
	public function permissions(string $proof): \Generator {
		foreach ($this->marks as $mark) {
			$code = $this->symbol($proof, $mark);
			$raw = $this->symbol(null, $mark);
			yield ['keep'=>" tagged \"$code\"", 'release'=>" tag \"$raw\" tagged \"$code\""];
		}
	}

	/** Each original logical rule must run once. A rewritten tag must never enter another branch of the same rule. */
	public function variants(PolicyRule $rule, ?string $permit = null, bool $preserveRedirect = false): array {
		$tags = $rule->tags;
		if ($tags === null && $permit === null) {
			return [''];
		}
		// The result is independent of the incoming classification and provenance on an unconditional setter with its own permission.
		if ($permit !== null && !$preserveRedirect && $tags?->set !== null && $tags->match === null) {
			return [' tag "' . $this->symbol($permit, $tags->set) . '"'];
		}
		$stable = $rewrite = [];
		foreach ($this->proofs as $proof) {
			foreach ($this->marks as $mark) {
				if ($tags?->match !== null && (($mark === $tags->match) === $tags->invert)) {
					continue;
				}
				$before = $this->symbol($proof, $mark);
				$keep = $preserveRedirect && $proof !== null && str_starts_with($proof, 'FS_WAN_RDR_');
				$after = $this->symbol($keep ? $proof : ($permit ?? $proof), $tags?->set ?? $mark);
				if ($before === $after) {
					$stable[] = " tagged \"$before\"";
				} else {
					$rewrite[] = " tag \"$after\" tagged \"$before\"";
				}
			}
		}
		return [...$stable, ...$rewrite];
	}

	public function countLine(string $line): string {
		$this->bytes += strlen($line) + 1;
		if ($this->bytes > FsFilterSyntax::MAX_RULE_BYTES) {
			throw new InvalidArgumentException('Expanded packet-tag policy exceeds the native ruleset size limit.');
		}
		return $line;
	}
}
