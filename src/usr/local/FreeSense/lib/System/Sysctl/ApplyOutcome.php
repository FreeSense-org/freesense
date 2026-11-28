<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Sysctl;

/** What happened to one setting during an apply. */
final readonly class ApplyOutcome {
	public const string APPLIED = 'applied';
	public const string UNCHANGED = 'unchanged';
	public const string SKIPPED = 'skipped';
	public const string FAILED = 'failed';

	public function __construct(public string $name, public string $status, public string $message = '') {}

	public function failed(): bool {
		return $this->status === self::FAILED;
	}

	/** @return array{name:string,status:string,message:string} */
	public function toArray(): array {
		return ['name' => $this->name, 'status' => $this->status, 'message' => $this->message];
	}
}
