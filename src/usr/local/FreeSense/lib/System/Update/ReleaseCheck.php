<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

/**
 * The result of one check: the build this system runs, the release the channel offers (null when the check could not complete),
 * why this device must refuse it (fixed sentences from `ReleaseManifest`, `UpdateRefused`) and what the release means for the
 * operator (`rebootRequired`, `security`). `error` holds the sentence, and `errorCode` the `UpdateRefused` reason, of a check that failed before a release was known.
 */
final readonly class ReleaseCheck {
	/**
	 * @param list<string> $refusals
	 * @param bool $rollback the offered release is older than the one this system last installed (a channel rollback revision)
	 */
	public function __construct(public int $checkedAt, public string $channel, public ?string $current, public ?Release $offered, public array $refusals = [],
		public ?string $error = null, public ?string $errorCode = null, public bool $upToDate = false, public bool $updaterTooOld = false, public bool $rollback = false) {}

	/** Whether installing the offered release needs a restart; false when nothing is offered to install (the running build is the offered one). */
	public function rebootRequired(): bool {
		return !$this->upToDate && ($this->offered?->manifest->rebootRequired ?? false);
	}

	public function security(): bool {
		return $this->offered?->manifest->security ?? false;
	}

	/** Whether `apply` may be called with the offered release. */
	public function installable(): bool {
		return $this->offered !== null && !$this->upToDate && $this->refusals === [] && $this->error === null;
	}

	/** The `last_check` record of the state file. @return array<string,mixed> */
	public function toState(): array {
		$offered = $this->offered;
		return ['at' => $this->checkedAt, 'channel' => $this->channel, 'current' => $this->current,
			'offered' => $offered === null ? null : ['id' => $offered->id(), 'sequence' => $offered->sequence, 'created' => $offered->manifest->created,
				'reboot_required' => $offered->manifest->rebootRequired, 'security' => $offered->manifest->security, 'changes' => $offered->manifest->changes,
				'layers' => array_combine(ReleaseLayer::NAMES, array_map(static fn(ReleaseLayer $layer): string => $layer->digest, $offered->manifest->layers()))],
			'refusals' => $this->refusals, 'error' => $this->error, 'error_code' => $this->errorCode, 'up_to_date' => $this->upToDate, 'updater_too_old' => $this->updaterTooOld, 'rollback' => $this->rollback];
	}
}
