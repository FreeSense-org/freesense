<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Smtp;

use FreeSense\Notifications\Channel;
use FreeSense\Notifications\DeliveryResult;
use FreeSense\Notifications\Notice;
use FreeSense\Notifications\Notifier;
use DateTimeImmutable;
use InvalidArgumentException;

/** E-mail channel. The sender defaults to freesense@<host name> as in the pinned release. */
final readonly class SmtpNotifier implements Notifier {
	public function __construct(private SmtpSettings $settings, private SmtpClient $client) {}

	public function channel(): Channel {
		return Channel::Email;
	}

	public function configured(): bool {
		return $this->settings->usable();
	}

	public function send(Notice $notice, string $host): DeliveryResult {
		if (!$this->configured()) {
			return DeliveryResult::failed(Channel::Email, 'Unable to send an E-Mail notification without both an E-Mail server and a notification E-Mail address.');
		}
		$domain = SmtpAddress::valid('x@' . $host) ? $host : 'localhost.localdomain';
		try {
			$message = SmtpMessage::create($this->settings->from !== '' ? $this->settings->from : 'freesense@' . $domain, $this->settings->notify,
				$domain . ' - ' . $notice->subject, 'Severity: ' . $notice->severity->label() . "\n\n" . $notice->body,
				new DateTimeImmutable('@' . $notice->createdAt), bin2hex(random_bytes(10)) . '@' . $domain);
		} catch (InvalidArgumentException) {
			return DeliveryResult::failed(Channel::Email, 'The From or notification E-Mail address is not a plain address. Correct it and save.');
		}
		try {
			$this->client->send($this->settings, $message);
		} catch (SmtpFailure $failure) {
			return DeliveryResult::failed(Channel::Email, $failure->getMessage(), $failure->retry);
		}
		return DeliveryResult::sent(Channel::Email, 'E-Mail sent.');
	}
}
