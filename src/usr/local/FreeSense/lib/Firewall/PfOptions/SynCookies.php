<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\PfOptions;

use FreeSense\Validation\InvalidField;

/** SYN cookie mode. Never is the packet filter default and emits nothing. Adaptive switches at start and end percent of the state table. */
final readonly class SynCookies {
	public const array MODES = ['never', 'adaptive', 'always'];
	public const int DEFAULT_START = 25;
	public const int DEFAULT_END = 12;

	public function __construct(public string $mode = 'never', public ?int $start = null, public ?int $end = null) {
		if (!in_array($mode, self::MODES, true)) {
			throw new InvalidField('syncookies', 'Choose when SYN cookies are used.');
		}
		foreach (['syncookies_start' => $start, 'syncookies_end' => $end] as $field => $value) {
			if ($value !== null && ($mode !== 'adaptive' || $value < 1 || $value > 100)) {
				throw new InvalidField($field, $mode === 'adaptive' ? 'Enter a percentage from 1 to 100.' : 'Start and end apply to the adaptive mode only.');
			}
		}
		if ($mode === 'adaptive' && ($start ?? self::DEFAULT_START) <= ($end ?? self::DEFAULT_END)) {
			throw new InvalidField('syncookies_start', 'The start percentage must be higher than the end percentage.');
		}
	}

	public function isDefault(): bool {
		return $this->mode === 'never';
	}

	public function line(): ?string {
		return match ($this->mode) {
			'always' => 'set syncookies always',
			'adaptive' => 'set syncookies adaptive (start ' . ($this->start ?? self::DEFAULT_START) . '%, end ' . ($this->end ?? self::DEFAULT_END) . '%)',
			default => null,
		};
	}
}
