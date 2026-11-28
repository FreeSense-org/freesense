<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Nic;

/**
 * What the WebUI needs from NIC Settings (implemented by NicSettingsService; a test double implements it too).
 * Every write names the revision it was based on and is refused with DomainException when it is stale.
 * Field errors are Validation\InvalidField; a failed native apply restores the previous state and throws RuntimeException.
 * A write calls $authorize(DOMDocument) under its own configuration write lock before it changes anything.
 */
interface NicSettingsOperations {
	public function inventory(): array;

	/** @throws \OutOfBoundsException for an unknown adapter. */
	public function adapter(string $id): array;

	public function profile(): array;

	/** @return array{message:string,reboot:bool,revision:string} */
	public function saveAdapter(string $id, array $input, ?callable $authorize = null): array;

	/** @return array{message:string,reboot:bool,revision:string} */
	public function applyRecommended(string $id, string $revision, ?callable $authorize = null): array;

	/** @return array{message:string,reboot:bool,revision:string} */
	public function saveProfile(array $input, ?callable $authorize = null): array;
}
