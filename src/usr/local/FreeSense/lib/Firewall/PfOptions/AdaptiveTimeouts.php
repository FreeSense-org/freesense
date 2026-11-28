<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\PfOptions;

use FreeSense\Validation\InvalidField;

/** State table fill levels between which all timeouts scale down linearly. Start 0 and end 0 turn adaptive timeouts off. */
final readonly class AdaptiveTimeouts {
	public function __construct(public int $start, public int $end) {
		foreach (['adaptivestart' => $start, 'adaptiveend' => $end] as $field => $value) {
			if ($value < 0 || $value > StateTimeout::MAX_SECONDS) {
				throw new InvalidField($field, 'Enter a whole number from 0 to ' . StateTimeout::MAX_SECONDS . '.');
			}
		}
		if ($start > $end) {
			throw new InvalidField('adaptiveend', 'The adaptive end must not be lower than the adaptive start.');
		}
	}

	public function line(): string {
		return 'set timeout { adaptive.start ' . $this->start . ', adaptive.end ' . $this->end . ' }';
	}
}
