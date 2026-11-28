<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications;

use Closure;
use DomainException;

/**
 * Sends one test message on one channel with the saved settings (as the pinned page did) and reports a clear result.
 * A test works while the channel is switched off, bypasses the repeat hold, and never reports a secret.
 */
final readonly class NotificationTester {
	private const array SUCCESS = [
		'email' => 'SMTP testing e-mail successfully sent',
		'telegram' => 'Telegram testing message successfully sent',
		'webhook' => 'Webhook testing message successfully sent',
	];

	/** @param Closure():int $clock */
	public function __construct(private NotifierFactory $notifiers, private TestThrottle $throttle, private NoticeInbox $inbox, private Closure $clock) {}

	/**
	 * @return array{ok:bool,message:string}
	 * @throws DomainException when a test ran moments ago
	 */
	public function run(Channel $channel, NotificationContext $context): array {
		$notifier = $this->notifiers->build($context)[$channel->value];
		if (!$notifier->configured()) {
			return ['ok' => false, 'message' => $notifier->send(Notice::create(Severity::Info, 'Test', '', 0), $context->host)->message];
		}
		if (!$this->throttle->claim()) {
			throw new DomainException('A test message was sent a moment ago. Wait ' . TestThrottle::SECONDS . ' seconds before the next test.');
		}
		$notice = Notice::create(Severity::Info, 'Test message', 'This is a ' . $channel->label() . ' test message from FreeSense. It is safe to ignore this message.', ($this->clock)());
		$result = $notifier->send($notice, $context->host);
		$message = $result->ok ? self::SUCCESS[$channel->value] : $result->message;
		// The administrator sees the outcome in the notice centre as well as on the page.
		$this->inbox->add(Notice::create($result->ok ? Severity::Info : Severity::Warning,
			($result->ok ? 'Test notification sent: ' : 'Test notification failed: ') . $channel->label(), $message, ($this->clock)(),
			'notifications', '/system/advanced/notifications'));
		return ['ok' => $result->ok, 'message' => $message];
	}
}
