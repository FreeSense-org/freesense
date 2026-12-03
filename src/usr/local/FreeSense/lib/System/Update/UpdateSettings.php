<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

use DOMDocument;
use DomainException;

/**
 * The update settings of System > Update > Update Settings: the update policy (`system/update/policy`, see `UpdatePolicy`). They are
 * stored and validated here; the update itself and the scheduler read them. Saving writes the policy element only: every other
 * element of the configuration, including the retired 1.2 elements `system/pkg_repo_conf_path`, `system/firmware` and
 * `system/gitsync` of an imported configuration, is neither read nor changed.
 */
final readonly class UpdateSettings {
	public const string ERROR_CHANNEL = 'That firmware branch would downgrade the running system and cannot be selected.';

	public function __construct(public UpdatePolicy $policy) {}

	public static function read(DOMDocument $document): self {
		return new self(UpdatePolicy::read($document));
	}

	/** @return array{revision:string,check_interval:string,check_day:int,check_time:string,behaviour:string,security_auto:bool,channel:string,window_start:string,window_end:string} */
	public static function draft(DOMDocument $document): array {
		$view = self::read($document)->view();
		return ['revision' => hash('sha256', json_encode($view, JSON_THROW_ON_ERROR))] + $view;
	}

	/** @return array<string,mixed> the policy as the form fields name it */
	public function view(): array {
		return $this->policy->view();
	}

	/**
	 * Validate every value, then write the policy element only.
	 * @param array<string,mixed> $fields the policy fields (without the revision)
	 * @return array<string,mixed> the new draft
	 */
	public static function replace(DOMDocument $document, string $revision, array $fields, UpdateChannelCatalog $catalog): array {
		if (!hash_equals(self::draft($document)['revision'], $revision)) {
			throw new DomainException('The update settings changed. Refresh before saving.');
		}
		UpdatePolicy::fromFields($fields, $catalog)->write($document);
		return self::draft($document);
	}
}
