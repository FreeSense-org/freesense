<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\PfOptions;

/**
 * Whether states are bound to the interface that created them. Interface bound is the policy compiled into every rule
 * and the default; floating makes the compiled rules use floating states instead.
 */
enum StatePolicy: string {
	case IfBound = 'if-bound';
	case Floating = 'floating';

	/** A stored value that is not a known name (an empty "default" choice, a damaged backup) is the default. */
	public static function fromStored(?string $text): self {
		return self::tryFrom($text ?? '') ?? self::IfBound;
	}

	/** Rewrite the state clause of already compiled filter text. Interface bound text is returned unchanged. */
	public function apply(string $filterText): string {
		return $this === self::IfBound ? $filterText : str_replace('keep state (if-bound)', 'keep state (floating)', $filterText);
	}
}
