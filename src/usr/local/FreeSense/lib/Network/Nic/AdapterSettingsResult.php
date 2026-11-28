<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Nic;

/** The outcome of validating one adapter's input: a normalized record or field errors. */
final readonly class AdapterSettingsResult {
	/** @param list<NicFieldError> $errors */
	public function __construct(public ?AdapterSettings $settings, public array $errors) {}

	public function valid(): bool {
		return $this->errors === [] && $this->settings !== null;
	}
}
