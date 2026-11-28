<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\PfOptions;

/**
 * Packet normalization. The default policy emits no scrub rule (the packet filter reassembles fragments by itself),
 * so a scrub line appears only when an option asks for it. Disabling scrub suppresses that line.
 */
final readonly class ScrubOptions {
	public function __construct(public bool $noDontFragment = false, public bool $randomId = false, public bool $disabled = false) {}

	public function isDefault(): bool {
		return !$this->noDontFragment && !$this->randomId && !$this->disabled;
	}

	public function line(): ?string {
		if ($this->disabled || (!$this->noDontFragment && !$this->randomId)) {
			return null;
		}
		return 'scrub all' . ($this->noDontFragment ? ' no-df' : '') . ($this->randomId ? ' random-id' : '') . ' fragment reassemble';
	}
}
