<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

/**
 * Derived SA timers of a phase 1 or phase 2 entry, exactly as the pinned ipsec_get_*_time() helpers compute them: an empty
 * rekey/reauth/rand time is derived from the life time, and the life time from the larger renewal time. A phase 1 is
 * recognised by its `iketype` (1.2 semantics: a phase 1 always has one).
 */
final readonly class Lifetimes {
	/** @param array<string,mixed> $entry stored fields (strings) */
	public function __construct(private array $entry) {}

	private function text(string $key): string {
		$value = $this->entry[$key] ?? '';
		return is_scalar($value) ? trim((string)$value) : '';
	}

	private function number(string $key): int {
		return (int)$this->text($key);
	}

	private function phase1(): bool {
		return $this->text('iketype') !== '';
	}

	public function rekey(): int {
		if ($this->text('rekey_time') !== '') {
			return $this->number('rekey_time');
		}
		if ($this->number('lifetime') > 0) {
			return (int)($this->number('lifetime') * 0.9);
		}
		return $this->phase1() ? 14400 : 3600;
	}

	public function reauth(): int {
		if ($this->text('reauth_time') !== '') {
			return $this->number('reauth_time');
		}
		if ($this->number('lifetime') > 0) {
			return $this->text('iketype') === 'ikev1' ? (int)($this->number('lifetime') * 0.9) : 0;
		}
		return 0;
	}

	public function renewMax(): int {
		return max($this->rekey(), $this->reauth());
	}

	public function life(): int {
		if ($this->number('lifetime') > 0) {
			return $this->number('lifetime');
		}
		$renew = $this->renewMax();
		if ($renew > 0) {
			return (int)($renew / 0.9);
		}
		return $this->phase1() ? 16000 : 4000;
	}

	public function over(): int {
		$life = $this->life();
		$renew = $this->renewMax();
		if ($life > 0 && $renew > 0) {
			return $life - $renew;
		}
		if ($life > 0) {
			return (int)($life * 0.1);
		}
		return $renew > 0 ? (int)($renew * 0.1) : 0;
	}

	public function rand(): int {
		return $this->text('rand_time') !== '' ? $this->number('rand_time') : $this->over();
	}
}
