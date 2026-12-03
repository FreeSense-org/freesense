<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

/**
 * What the update policy needs from the release updater: read the state of the last check, check now, and install the release
 * the last check offered. The Settings page and the scheduler depend on this interface only; `ReleaseUpdateRunner` satisfies it
 * with `ReleaseUpdate`. The updater keeps the state (offered release, time, refusal); the policy code keeps no second copy.
 */
interface UpdateRunner {
	/** The state of the last check. Reads no network. */
	public function status(): UpdateStatus;

	/**
	 * Fetch and verify the channel, record the result and return it.
	 * @throws \DomainException|\RuntimeException when the channel cannot be read or verified (an `UpdateRefused` is a DomainException);
	 *         the message is an operator-facing sentence
	 */
	public function check(): UpdateStatus;

	/**
	 * Install the release the last check offered and return the state after it.
	 * @throws \DomainException when nothing is offered or the system cannot install it (for example without boot environments)
	 * @throws \RuntimeException when the installation fails
	 */
	public function apply(): UpdateStatus;
}
