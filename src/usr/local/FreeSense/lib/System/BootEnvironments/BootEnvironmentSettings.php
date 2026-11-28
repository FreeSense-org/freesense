<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\BootEnvironments;

use DOMDocument;
use DomainException;
use FreeSense\Notifications\ConfigSection;
use FreeSense\Validation\InvalidField;

/**
 * System > Boot Environments > Settings, stored under `system/bootenv` with the 1.2 element names and meanings: `enabled` and
 * `automatic_rollback` are the text "true" or "false" (absent means on), `retention_auto` keeps 1 to 10 automatic environments
 * (default 3) and `health_timeout` gives the first boot 60 to 900 seconds to pass its health check (default 300). Readers clamp a
 * stored value the way the 1.2 upgrade script did, so a hand-edited configuration still runs.
 * Consumers: System Update (`enabled`, `retention_auto`, `health_timeout`) and the first-boot check (`automatic_rollback`).
 */
final readonly class BootEnvironmentSettings {
	public const int RETENTION_DEFAULT = 3;
	public const int RETENTION_MIN = 1;
	public const int RETENTION_MAX = 10;
	public const int TIMEOUT_DEFAULT = 300;
	public const int TIMEOUT_MIN = 60;
	public const int TIMEOUT_MAX = 900;

	public function __construct(public bool $enabled = true, public bool $automaticRollback = true, public int $retentionAuto = self::RETENTION_DEFAULT,
		public int $healthTimeout = self::TIMEOUT_DEFAULT) {}

	public static function read(DOMDocument $document): self {
		$section = ConfigSection::find($document, 'system', 'bootenv');
		$retention = self::number($section->text('retention_auto'), self::RETENTION_DEFAULT);
		$timeout = self::number($section->text('health_timeout'), self::TIMEOUT_DEFAULT);
		return new self(trim((string)$section->text('enabled')) !== 'false', trim((string)$section->text('automatic_rollback')) !== 'false',
			max(self::RETENTION_MIN, $retention), min(self::TIMEOUT_MAX, max(self::TIMEOUT_MIN, $timeout)));
	}

	/** @return array{revision:string,enabled:bool,automatic_rollback:bool,retention_auto:int,health_timeout:int} */
	public static function draft(DOMDocument $document): array {
		$view = self::read($document)->view();
		return ['revision' => hash('sha256', json_encode($view, JSON_THROW_ON_ERROR))] + $view;
	}

	/** @return array{enabled:bool,automatic_rollback:bool,retention_auto:int,health_timeout:int} */
	public function view(): array {
		return ['enabled' => $this->enabled, 'automatic_rollback' => $this->automaticRollback, 'retention_auto' => $this->retentionAuto,
			'health_timeout' => $this->healthTimeout];
	}

	/**
	 * Validate every value, then write the four elements of `system/bootenv`; other children of `system/bootenv` stay.
	 * @param array{enabled:bool,automatic_rollback:bool,retention_auto:int,health_timeout:int} $fields
	 * @return array{revision:string,enabled:bool,automatic_rollback:bool,retention_auto:int,health_timeout:int}
	 */
	public static function replace(DOMDocument $document, string $revision, array $fields): array {
		if (!hash_equals(self::draft($document)['revision'], $revision)) {
			throw new DomainException('The boot environment settings changed. Refresh before saving.');
		}
		$retention = $fields['retention_auto'];
		if ($retention < self::RETENTION_MIN || $retention > self::RETENTION_MAX) {
			throw new InvalidField('retention_auto', 'Enter a number from 1 to 10.');
		}
		$timeout = $fields['health_timeout'];
		if ($timeout < self::TIMEOUT_MIN || $timeout > self::TIMEOUT_MAX) {
			throw new InvalidField('health_timeout', 'Enter a number of seconds from 60 to 900.');
		}
		$section = ConfigSection::create($document, 'system', 'bootenv');
		$section->set('enabled', $fields['enabled'] ? 'true' : 'false');
		$section->set('automatic_rollback', $fields['automatic_rollback'] ? 'true' : 'false');
		$section->set('retention_auto', (string)$retention);
		$section->set('health_timeout', (string)$timeout);
		return self::draft($document);
	}

	private static function number(?string $text, int $default): int {
		$text = trim((string)$text);
		return preg_match('/\A[0-9]{1,6}\z/', $text) === 1 ? (int)$text : $default;
	}
}
