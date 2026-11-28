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

/** Telegram channel: one sendMessage call to the fixed Bot API host. The API key only appears in the request path. */
final readonly class TelegramNotifier implements Notifier {
	public const string HOST = 'api.telegram.org';

	public function __construct(private TelegramSettings $settings, private HttpsPoster $poster) {}

	public function channel(): Channel {
		return Channel::Telegram;
	}

	public function configured(): bool {
		return $this->settings->usable();
	}

	public function send(Notice $notice, string $host): DeliveryResult {
		if (!$this->configured()) {
			return DeliveryResult::failed(Channel::Telegram, 'Unable to send a Telegram notification without both an API key and a Chat ID.');
		}
		$json = json_encode(['chat_id' => $this->settings->chatId, 'disable_web_page_preview' => true,
			'text' => $this->cut($host . "\n[" . $notice->severity->label() . '] ' . $notice->subject . "\n\n" . $notice->body)], JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE);
		$redactor = new Redactor($this->settings->token, $this->settings->chatId);
		try {
			$response = $this->poster->post(new HttpsRequest(self::HOST, 443, '/bot' . $this->settings->token . '/sendMessage', $json, false));
		} catch (HttpsFailure $failure) {
			return DeliveryResult::failed(Channel::Telegram, $redactor->clean($failure->getMessage(), 200), $failure->retry);
		}
		if ($response->status >= 200 && $response->status < 300) {
			return DeliveryResult::sent(Channel::Telegram, 'Message sent.');
		}
		$description = json_decode($response->body, true);
		$description = is_array($description) && is_string($description['description'] ?? null) ? $redactor->clean($description['description'], 100) : '';
		$hint = match (true) {
			in_array($response->status, [401, 404], true) => ' Check the API key.',
			$response->status === 400 || $response->status === 403 => ' Check the Chat ID and that the bot may write to it.',
			default => '',
		};
		return DeliveryResult::failed(Channel::Telegram, 'Telegram answered HTTP ' . $response->status . ($description === '' ? '' : ": $description") . '.' . $hint,
			$response->status === 429 || $response->status >= 500);
	}

	private function cut(string $text): string {
		if (strlen($text) <= 4000) return $text;
		$text = substr($text, 0, 3997);
		while ($text !== '' && preg_match('//u', $text) !== 1) $text = substr($text, 0, -1);
		return $text . '...';
	}
}
