<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications;

use Closure;
use FreeSense\Config\ConfigurationStore;

/**
 * The one entry point other components use to announce an event: `Dispatcher::send(severity, subject, body)`.
 * It always records the notice in the inbox behind the bell, then queues it for the channels that are enabled right now and
 * returns at once; `flush()` (run from cron or the boot sequence) delivers the queue and retries transient failures up to
 * five times.
 */
final readonly class Dispatcher {
	public const int MAX_ATTEMPTS = 5;

	/**
	 * @param Closure():NotificationContext $context reads the saved settings each time, so a change applies without a restart
	 * @param Closure():int $clock
	 */
	public function __construct(private Closure $context, private NotifierFactory $notifiers, private NoticeQueue $queue, private NoticeInbox $inbox, private Closure $clock) {}

	/** The dispatcher the appliance uses: the saved settings of this configuration, the real transports and the persistent inbox. */
	public static function standard(ConfigurationStore $store, string $queueDirectory = '/var/db/freesense/notice-queue'): self {
		$clock = static fn(): int => time();
		return new self(static fn(): NotificationContext => NotificationContext::fromDocument($store->document()), NotifierFactory::standard(),
			new NoticeQueue($queueDirectory, $clock), NoticeInbox::standard(), $clock);
	}

	/**
	 * @param ?string $source stable slug of the raising component (shown with the notice in the bell)
	 * @param string $url local page path that explains the event
	 * @param bool $localOnly keep the notice in the bell and send nothing to the channels
	 * @param ?list<string> $channels deliver only to these channels (Channel values) among the enabled ones; null means all enabled
	 * @return bool true when the notice was queued for a channel; false when none is enabled, an identical notice was sent
	 *              within the hour or the notice is local only (it is in the inbox in every case)
	 */
	public function send(Severity $severity, string $subject, string $body, ?string $source = null, string $url = '', bool $localOnly = false, ?array $channels = null): bool {
		$now = ($this->clock)();
		$notice = Notice::create($severity, $subject, $body, $now, $source ?? Notice::DEFAULT_SOURCE, $url);
		$this->inbox->add($notice);
		$active = ($this->context)()->activeChannels();
		if ($channels !== null) $active = array_values(array_filter($active, static fn(Channel $channel): bool => in_array($channel->value, $channels, true)));
		return !$localOnly && $this->queue->enqueue($notice, $active);
	}

	/** Queue and deliver straight away, for an event that must not wait for the next flush. */
	public function sendNow(Severity $severity, string $subject, string $body, ?string $source = null, string $url = ''): array {
		return $this->send($severity, $subject, $body, $source, $url) ? $this->flush() : [];
	}

	/** @return list<DeliveryResult> one per attempt made */
	public function flush(): array {
		$context = ($this->context)();
		$notifiers = $this->notifiers->build($context);
		$active = $context->activeChannels();
		$results = [];
		foreach ($this->queue->entries() as $entry) {
			$remaining = [];
			foreach ($entry->channels as $channel) {
				if (!in_array($channel, $active, true)) {
					continue;
				}
				$result = $notifiers[$channel->value]->send($entry->notice, $context->host);
				$results[] = $result;
				if (!$result->ok && $result->retry && $entry->attempts + 1 < self::MAX_ATTEMPTS) {
					$remaining[] = $channel;
				}
			}
			$this->queue->settle($entry, $remaining);
		}
		return $results;
	}
}
