<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications;

use DOMDocument;
use FreeSense\Config\SystemIdentity;

/** The saved notification settings together with the host name that identifies this appliance in every message. */
final readonly class NotificationContext {
	public const string FALLBACK_HOST = 'freesense.localdomain';

	public function __construct(public NotificationSettings $settings, public string $host) {}

	public static function fromDocument(DOMDocument $document): self {
		return new self(NotificationSettings::read($document), SystemIdentity::name($document) ?? self::FALLBACK_HOST);
	}

	/** The channels a notice is sent to: enabled and complete. E-mail follows the old "Disable SMTP" switch. */
	public function activeChannels(): array {
		$active = [];
		if (!$this->settings->smtp->disabled && $this->settings->smtp->usable()) $active[] = Channel::Email;
		if ($this->settings->telegram->enabled && $this->settings->telegram->usable()) $active[] = Channel::Telegram;
		if ($this->settings->webhook->enabled && $this->settings->webhook->usable()) $active[] = Channel::Webhook;
		return $active;
	}
}
