<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Notifications\Channel;
use FreeSense\Notifications\NoticeInbox;
use FreeSense\Notifications\NotificationContext;
use FreeSense\Notifications\NotificationSettings;
use FreeSense\Notifications\NotificationTester;
use FreeSense\Notifications\NotifierFactory;
use FreeSense\Notifications\Smtp\SmtpSecurity;
use FreeSense\Notifications\Smtp\SmtpSettings;
use FreeSense\Notifications\TestThrottle;
use FreeSense\Notifications\Channels\WebhookUrl;
use InvalidArgumentException;

/**
 * System > Advanced > Notifications. Save validates every value before it writes and never returns a secret;
 * a test sends one message through one channel using the saved settings and answers with the result.
 */
enum NotificationForm: string implements SystemCommand {
	case Save = 'saveNotifications';
	case TestEmail = 'testNotificationEmail';
	case TestTelegram = 'testNotificationTelegram';
	case TestWebhook = 'testNotificationWebhook';

	public const string PAGE = '/system/advanced/notifications';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . match ($this) {
			self::Save => '', self::TestEmail => '/test/email', self::TestTelegram => '/test/telegram', self::TestWebhook => '/test/webhook',
		};
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditAdvancedNotifications;
	}

	public function channel(): ?Channel {
		return match ($this) {
			self::Save => null, self::TestEmail => Channel::Email, self::TestTelegram => Channel::Telegram, self::TestWebhook => Channel::Webhook,
		};
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => []];
		if ($this === self::Save) {
			$flag = static fn(string $label): array => ['type' => 'boolean', 'required' => true, 'label' => $label];
			$text = static fn(string $label, int $max, ?string $format = null): array => ['type' => 'string', 'required' => true, 'label' => $label,
				'maxBytes' => $max] + ($format === null ? [] : ['format' => $format]);
			$secret = static fn(string $label, int $max): array => ['type' => 'string', 'required' => false, 'label' => $label, 'maxBytes' => $max, 'sensitive' => true];
			$schema['fields'] = [
				'revision' => ['type' => 'revision', 'required' => true],
				'cert_enable_notify' => $flag('Enable daily notifications of expired and soon-to-expire certificates'),
				'revoked_cert_ignore_notify' => $flag('Ignore notifications for revoked certificates'),
				'certexpiredays' => ['type' => 'integer', 'required' => true, 'label' => 'Certificate Expiration Threshold', 'min' => 1, 'max' => 3650],
				'disable_smtp' => $flag('Disable SMTP Notifications'),
				'smtpipaddress' => $text('E-Mail server', 253, 'networkHostOrEmpty'),
				'smtpport' => ['type' => 'integer', 'required' => true, 'label' => 'SMTP Port of E-Mail server', 'min' => 1, 'max' => 65535],
				'smtptimeout' => ['type' => 'integer', 'required' => true, 'label' => 'Connection timeout to E-Mail server', 'min' => 1, 'max' => SmtpSettings::MAX_TIMEOUT],
				'smtpsecurity' => ['type' => 'enum', 'required' => true, 'label' => 'Secure SMTP Connection', 'choices' => array_column(SmtpSecurity::cases(), 'value')],
				'sslvalidate' => $flag('Validate the SSL/TLS certificate presented by the server'),
				'smtpfromaddress' => $text('From e-mail address', 254, 'emailOrEmpty'),
				'smtpnotifyemailaddress' => $text('Notification E-Mail address', 254, 'emailOrEmpty'),
				'smtpusername' => $text('Notification E-Mail auth username (optional)', 128, 'printableLine'),
				'smtppassword' => $secret('Notification E-Mail auth password', 256),
				'smtpauthmech' => ['type' => 'enum', 'required' => true, 'label' => 'Notification E-Mail auth mechanism', 'choices' => SmtpSettings::MECHANISMS],
				'consolebell' => $flag('Enable the console bell'),
				'disablebeep' => $flag('Disable the startup/shutdown beep'),
				'enable_telegram' => $flag('Enable Telegram Notifications'),
				'api' => $secret('API Key', 128),
				'chatid' => $text('Chat ID', 64),
				'enable_webhook' => $flag('Enable Webhook Notifications'),
				'webhookurl' => $secret('Webhook address', WebhookUrl::MAX_BYTES),
				'webhook_allow_private' => $flag('Allow private and local network targets'),
			];
			$schema['checks'] = [['kind' => 'requiredWhen', 'field' => 'chatid', 'other' => 'enable_telegram', 'equals' => true]];
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		return $this->run($store, $values, $authorize, $this->channel() === null ? null : self::tester($store));
	}

	/** The tester that sends over the real network. Tests call run() with a tester built on fake transports. */
	public static function tester(ConfigurationStore $store): NotificationTester {
		$clock = static fn(): int => time();
		return new NotificationTester(NotifierFactory::standard(), new TestThrottle($store->directory . '/notices', $clock), NoticeInbox::standard(), $clock);
	}

	public function run(ConfigurationStore $store, array $values, callable $authorize, ?NotificationTester $tester): array {
		$channel = $this->channel();
		if ($channel === null) {
			try {
				return $store->editDocument(function (DOMDocument $document) use ($authorize, $values): array {
					$authorize($document);
					$fields = $values;
					unset($fields['revision']);
					return NotificationSettings::replace($document, $values['revision'], $fields);
				});
			} catch (DomainException $error) {
				throw new FormError(409, 'revision_conflict', $error->getMessage());
			} catch (InvalidArgumentException $error) {
				throw FormError::validation($error, $this->schema()['fields'], 'Check the notification settings.');
			}
		}
		$document = $store->document();
		$authorize($document);
		try {
			return $tester->run($channel, NotificationContext::fromDocument($document));
		} catch (DomainException $error) {
			throw new FormError(429, 'rate_limited', $error->getMessage());
		}
	}

	public static function page(DOMDocument $document): array {
		return NotificationSettings::draft($document);
	}
}
