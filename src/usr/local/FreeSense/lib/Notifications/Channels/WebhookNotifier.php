<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Channels;

use FreeSense\Notifications\Channel;
use FreeSense\Notifications\DeliveryResult;
use FreeSense\Notifications\Https\HttpsFailure;
use FreeSense\Notifications\Https\HttpsPoster;
use FreeSense\Notifications\Https\HttpsRequest;
use FreeSense\Notifications\Notice;
use FreeSense\Notifications\Notifier;
use FreeSense\Notifications\Redactor;
use InvalidArgumentException;

/**
 * Generic webhook channel (replaces Slack). It POSTs one JSON document to the saved https address. `text` and `content`
 * carry the readable message so Slack-compatible, Mattermost and Discord style endpoints accept it; `severity`, `host`,
 * `subject` and `body` are for receivers that want the parts. The address is never shown, only its host.
 */
final readonly class WebhookNotifier implements Notifier {
	public function __construct(private WebhookSettings $settings, private HttpsPoster $poster) {}

	public function channel(): Channel {
		return Channel::Webhook;
	}

	public function configured(): bool {
		return $this->settings->usable();
	}

	public function send(Notice $notice, string $host): DeliveryResult {
		if (!$this->configured()) {
			return DeliveryResult::failed(Channel::Webhook, 'Unable to send a webhook notification without a webhook address.');
		}
		try {
			$url = WebhookUrl::parse($this->settings->url);
		} catch (InvalidArgumentException) {
			return DeliveryResult::failed(Channel::Webhook, 'The saved webhook address is not a valid https address.');
		}
		$text = $host . ' [' . $notice->severity->label() . '] ' . $notice->subject . ($notice->body === '' ? '' : "\n" . $notice->body);
		$json = json_encode(['text' => $text, 'content' => $text, 'severity' => $notice->severity->value, 'host' => $host,
			'subject' => $notice->subject, 'body' => $notice->body, 'time' => gmdate('c', $notice->createdAt)], JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE);
		$redactor = new Redactor($this->settings->url, ...$url->secretParts());
		try {
			$response = $this->poster->post(new HttpsRequest($url->host, $url->port, $url->target, $json, $this->settings->allowPrivate));
		} catch (HttpsFailure $failure) {
			return DeliveryResult::failed(Channel::Webhook, $redactor->clean($failure->getMessage(), 200), $failure->retry);
		}
		if ($response->status >= 200 && $response->status < 300) {
			return DeliveryResult::sent(Channel::Webhook, 'Message sent.');
		}
		if ($response->status >= 300 && $response->status < 400) {
			return DeliveryResult::failed(Channel::Webhook, $url->describe() . ' answered with a redirect. Redirects are not followed; save the final address.');
		}
		return DeliveryResult::failed(Channel::Webhook, $url->describe() . ' answered HTTP ' . $response->status . '.', $response->status === 429 || $response->status >= 500);
	}
}
