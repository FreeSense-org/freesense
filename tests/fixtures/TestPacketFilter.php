<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Firewall\Activation\FsFirewallBackend;
use FreeSense\Firewall\Activation\FsFilterFingerprint;
use FreeSense\Firewall\Activation\SavedCandidate;

/** Stand in for the native device only. The journal, locks, revisions and saved policies are real. */
final class TestPacketFilter implements FsFirewallBackend {
	public array $native;
	public string $fault = '';
	public int $loads = 0;
	public int $preparations = 0;
	public array $retiredLabels = [];

	public function retireLeaseStates(SavedCandidate $previous, array $effectiveNative): void {
		assert(!$previous->leaseClosed && $previous->leaseLabel !== null && FsFilterFingerprint::same($effectiveNative, $this->native));
		if ($this->fault === 'before-retire') {
			throw new Error('Simulated interruption before native state retirement.');
		}
		$this->retiredLabels[] = $previous->leaseLabel;
		if ($this->fault === 'after-retire') {
			throw new Error('Simulated interruption after native state retirement.');
		}
	}

	public function __construct() {
		$this->reset();
	}
	public function reset(): void {
		$this->native = ['enabled' => false, 'empty' => true, 'filter_sha256' => hash('sha256', ''), 'nat_sha256' => hash('sha256', '')];
	}
	public function inspect(): array {
		return $this->native;
	}
	public function withPreparedWithdrawal(SavedCandidate $approvedOpen, array $expectedOpen, callable $operation): mixed {
		if ($approvedOpen->leaseClosed || $approvedOpen->leaseLabel === null || !FsFilterFingerprint::same($this->native, $expectedOpen)) {
			throw new DomainException('Unrecognized fake open generation.');
		}
		return $this->withPrepared($approvedOpen->closedLeasePolicy(), $operation);
	}

	public function withPrepared(SavedCandidate $candidate, callable $operation): mixed {
		++$this->preparations;
		$filter = preg_replace('/^table <[^\n]+\n/m', '', $candidate->text);
		$wanted = $this->nativeForText($filter);
		if ($candidate->tables !== []) {
			$wanted['tables'] = FsFilterFingerprint::tablesFor($candidate);
		}
		return $operation($wanted, fn(array $before, bool $enable = false): array => $this->load($wanted, $before, $enable));
	}
	public function nativeForText(string $candidate): array {
		$candidate = preg_replace('/^#[^\n]*\n/m','',$candidate);
		$seconds = 0;
		if (preg_match('/\Aset timeout src\.track ([0-9]+)\n/', $candidate, $match)) {
			$seconds = (int)$match[1];
			$candidate = substr($candidate, strlen($match[0]));
		}
		return FsFilterFingerprint::withTimeout(['enabled' => true, 'empty' => false, 'filter_sha256' => hash('sha256', $candidate), 'nat_sha256' => hash('sha256', '')], $seconds);
	}
	private function load(array $wanted, array $expectedBefore, bool $enable): array {
		verifyActivation($expectedBefore === $this->native && $enable === !$this->native['enabled'], 'Incorrect native load precondition.');
		++$this->loads;
		if ($this->fault === 'refuse') {
			throw new RuntimeException('Native refusal.');
		}
		if ($this->fault === 'before') {
			throw new Error('Simulated process exit before native load.');
		}
		if ($this->fault === 'before-timeout') {
			$this->native = FsFilterFingerprint::withTimeout($wanted, $expectedBefore['source_tracking_timeout'] ?? 0);
			$this->native['enabled'] = $expectedBefore['enabled'];
			throw new Error('Simulated exit after rules and before the global timeout.');
		}
		$this->native = $wanted;
		if ($this->fault === 'before enable') {
			$this->native['enabled'] = false;
			throw new Error('Simulated exit before enabling.');
		}
		if ($this->fault === 'after') {
			throw new Error('Simulated exit after kernel load.');
		}
		return $this->native;
	}
}

function verifyActivation(bool $condition, string $reason): void {
	if (!$condition) {
		throw new RuntimeException($reason);
	}
}
function rejectActivation(Closure $operation, string $exception): void {
	try {
		$operation();
	} catch (Throwable $error) {
		if ($error::class === $exception) {
			return;
		}
		throw $error;
	}
	throw new LogicException("Missing expected $exception.");
}

