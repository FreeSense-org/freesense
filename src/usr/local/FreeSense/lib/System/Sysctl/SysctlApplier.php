<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Sysctl;

/**
 * Sets kernel values and checks every one by reading it back. A value that cannot be written, or that the kernel did not
 * keep, is put back to what it was before and reported as failed. Optional settings (the built-in defaults) are skipped
 * when the running kernel does not have them; required settings (custom tunables) fail instead.
 */
final readonly class SysctlApplier {
	public function __construct(private SysctlKernel $kernel) {}

	/**
	 * @param array<string,string> $required name to value
	 * @param array<string,string> $optional name to value, applied first, never overriding a required name
	 * @return list<ApplyOutcome>
	 */
	public function apply(array $required, array $optional = []): array {
		$outcomes = [];
		foreach (array_diff_key($optional, $required) as $name => $value) {
			$outcomes[] = $this->one($name, $value, false);
		}
		foreach ($required as $name => $value) {
			$outcomes[] = $this->one($name, $value, true);
		}
		return $outcomes;
	}

	private function one(string $name, string $wanted, bool $mustExist): ApplyOutcome {
		$before = $this->kernel->read($name);
		if ($before === null) {
			return $mustExist ? new ApplyOutcome($name, ApplyOutcome::FAILED, 'The kernel has no such setting.')
				: new ApplyOutcome($name, ApplyOutcome::SKIPPED, 'The kernel has no such setting.');
		}
		if (SysctlKernel::same($before, $wanted)) {
			return new ApplyOutcome($name, ApplyOutcome::UNCHANGED);
		}
		$written = $this->kernel->write($name, $wanted);
		$after = $this->kernel->read($name);
		if ($written && $after !== null && $this->kept($name, $after, $wanted)) {
			return new ApplyOutcome($name, $after === $before ? ApplyOutcome::UNCHANGED : ApplyOutcome::APPLIED);
		}
		$restored = $after !== null && SysctlKernel::same($after, $before) ? true : $this->kernel->write($name, $before);
		return new ApplyOutcome($name, ApplyOutcome::FAILED, ($written ? 'The kernel did not keep the value.' : 'The kernel refused the value.')
			. ($restored ? ' The previous value was kept.' : ' The previous value could not be confirmed.'));
	}

	/**
	 * Whether the kernel took the value. It owns some bits of the entropy harvest mask (the pure hardware sources) and keeps
	 * them whatever is written, so there every wanted bit has to be present and additional ones are the kernel's.
	 */
	private function kept(string $name, string $after, string $wanted): bool {
		if (SysctlKernel::same($after, $wanted)) {
			return true;
		}
		$after = trim($after);
		return $name === 'kern.random.harvest.mask' && ctype_digit($after) && ctype_digit($wanted) && ((int)$after & (int)$wanted) === (int)$wanted;
	}
}
