<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications;

use FreeSense\Notifications\Channels\SoundSettings;
use FreeSense\Notifications\Channels\TelegramSettings;
use FreeSense\Notifications\Channels\WebhookSettings;
use FreeSense\Notifications\Smtp\SmtpSettings;
use DOMDocument;
use DomainException;

/**
 * Everything the System > Advanced > Notifications page owns. Saving validates every part first and writes only the
 * elements it owns; the Pushover and Slack elements of an imported 1.2 configuration, and every other section,
 * stay exactly as they were.
 */
final readonly class NotificationSettings {
	public function __construct(public CertificateExpirySettings $certificates, public SmtpSettings $smtp,
		public TelegramSettings $telegram, public WebhookSettings $webhook, public SoundSettings $sound) {}

	public static function read(DOMDocument $document): self {
		return new self(CertificateExpirySettings::read($document), SmtpSettings::read($document), TelegramSettings::read($document),
			WebhookSettings::read($document), SoundSettings::read($document));
	}

	/**
	 * The saved values without any secret. The revision covers these values and the "is set" markers only, so it can be
	 * shown to a user who may not read the secrets.
	 */
	public static function draft(DOMDocument $document): array {
		$view = self::read($document)->view();
		return ['revision' => hash('sha256', json_encode($view, JSON_THROW_ON_ERROR))] + $view;
	}

	public function view(): array {
		return $this->certificates->view() + $this->smtp->view() + $this->sound->view() + $this->telegram->view() + $this->webhook->view();
	}

	/** @param array<string,mixed> $fields the typed values of the save command, without `revision` */
	public static function replace(DOMDocument $document, string $revision, array $fields): array {
		$current = self::read($document);
		if (!hash_equals(self::draft($document)['revision'], $revision)) {
			throw new DomainException('Notification settings changed. Refresh before saving.');
		}
		$next = new self(CertificateExpirySettings::fromFields($fields), SmtpSettings::fromFields($fields, $current->smtp),
			TelegramSettings::fromFields($fields, $current->telegram), WebhookSettings::fromFields($fields, $current->webhook),
			SoundSettings::fromFields($fields));
		$next->certificates->write($document);
		$next->smtp->write($document);
		$next->telegram->write($document);
		$next->webhook->write($document);
		$next->sound->write($document);
		return self::draft($document);
	}
}
