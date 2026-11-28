<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications;

use DOMDocument;
use FreeSense\Validation\InvalidField;

/** Certificate expiry notice settings (`notifications/certexpire`), kept as the strings enabled and disabled. */
final readonly class CertificateExpirySettings {
	public const int DEFAULT_DAYS = 27;
	public const int MAX_DAYS = 3650;

	public function __construct(public bool $enabled, public bool $ignoreRevoked, public int $days) {}

	public static function read(DOMDocument $document): self {
		$section = ConfigSection::find($document, 'notifications', 'certexpire');
		$days = $section->text('expiredays');
		return new self($section->text('enable') !== 'disabled', $section->text('ignore_revoked') === 'enabled',
			$days !== null && preg_match('/\A[1-9][0-9]{0,3}\z/', trim($days)) === 1 && (int)$days <= self::MAX_DAYS ? (int)$days : self::DEFAULT_DAYS);
	}

	public static function fromFields(array $values): self {
		$days = $values['certexpiredays'];
		if (!is_int($days) || $days < 1 || $days > self::MAX_DAYS) {
			throw new InvalidField('certexpiredays', 'Certificate Expiration Threshold must be a positive integer of at most ' . self::MAX_DAYS . ' days.');
		}
		return new self($values['cert_enable_notify'], $values['revoked_cert_ignore_notify'], $days);
	}

	public function write(DOMDocument $document): void {
		$section = ConfigSection::create($document, 'notifications', 'certexpire');
		$section->set('enable', $this->enabled ? 'enabled' : 'disabled');
		$section->set('ignore_revoked', $this->ignoreRevoked ? 'enabled' : 'disabled');
		$section->set('expiredays', (string)$this->days);
	}

	public function view(): array {
		return ['cert_enable_notify' => $this->enabled, 'revoked_cert_ignore_notify' => $this->ignoreRevoked, 'certexpiredays' => $this->days];
	}
}
