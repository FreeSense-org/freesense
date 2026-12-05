<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications;

use FreeSense\Notifications\Channels\TelegramNotifier;
use FreeSense\Notifications\Channels\WebhookNotifier;
use FreeSense\Notifications\Https\HttpsPoster;
use FreeSense\Notifications\Https\StreamHttpsTransport;
use FreeSense\Notifications\Https\SystemHostResolver;
use FreeSense\Notifications\Smtp\SmtpAddress;
use FreeSense\Notifications\Smtp\SmtpClient;
use FreeSense\Notifications\Smtp\SmtpNotifier;
use FreeSense\Notifications\Smtp\SmtpTransport;
use FreeSense\Notifications\Smtp\StreamSmtpTransport;
use FreeSense\System\Misc\ProxySettings;

/** Builds the channel implementations for a set of saved settings, over the transports it was given. */
final readonly class NotifierFactory {
	public function __construct(private SmtpTransport $smtp, private HttpsPoster $https) {}

	/** The transports that reach the network. Tests build the factory with fakes instead. */
	public static function standard(): self {
		return new self(new StreamSmtpTransport(), new HttpsPoster(new SystemHostResolver(), new StreamHttpsTransport(ProxySettings::standard(...))));
	}

	/** @return array<string,Notifier> by channel value */
	public function build(NotificationContext $context): array {
		$settings = $context->settings;
		$local = SmtpAddress::valid('x@' . $context->host) ? $context->host : 'localhost';
		return [
			Channel::Email->value => new SmtpNotifier($settings->smtp, new SmtpClient($this->smtp, $local)),
			Channel::Telegram->value => new TelegramNotifier($settings->telegram, $this->https),
			Channel::Webhook->value => new WebhookNotifier($settings->webhook, $this->https),
		];
	}
}
