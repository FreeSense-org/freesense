<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Channels;

use FreeSense\Notifications\ConfigSection;
use DOMDocument;
use FreeSense\Validation\InvalidField;

/** Telegram settings (`notifications/telegram`: enabled, api, chatid, as in the pinned release). The bot token is a secret. */
final readonly class TelegramSettings {
	public function __construct(public bool $enabled, public string $token, public string $chatId) {}

	public static function read(DOMDocument $document): self {
		$section = ConfigSection::find($document, 'notifications', 'telegram');
		return new self($section->flag('enabled'), trim($section->text('api') ?? ''), trim($section->text('chatid') ?? ''));
	}

	public static function fromFields(array $values, self $current): self {
		$token = array_key_exists('api', $values) ? $values['api'] : $current->token;
		$chat = trim($values['chatid']);
		if ($token !== '' && preg_match('/\A[A-Za-z0-9_:-]{1,128}\z/D', $token) !== 1) {
			throw new InvalidField('api', 'The only special characters permitted in the Telegram API string are _, - and :');
		}
		if ($chat !== '' && preg_match('/\A[A-Za-z0-9@_-]{1,64}\z/D', $chat) !== 1) {
			throw new InvalidField('chatid', 'The Chat ID can only contain @, _ or - as special characters');
		}
		if ($values['enable_telegram'] && $token === '') {
			throw new InvalidField('api', 'Enter the Telegram API key to enable Telegram notifications.');
		}
		if ($values['enable_telegram'] && $chat === '') {
			throw new InvalidField('chatid', 'Enter the Telegram Chat ID to enable Telegram notifications.');
		}
		return new self($values['enable_telegram'], $token, $chat);
	}

	public function usable(): bool {
		return $this->token !== '' && $this->chatId !== '';
	}

	public function write(DOMDocument $document): void {
		if (!$this->enabled && $this->token === '' && $this->chatId === '' && !ConfigSection::find($document, 'notifications', 'telegram')->exists()) return;
		$section = ConfigSection::create($document, 'notifications', 'telegram');
		$section->setFlag('enabled', $this->enabled);
		$section->setOrRemove('api', $this->token);
		$section->setOrRemove('chatid', $this->chatId);
	}

	public function view(): array {
		return ['enable_telegram' => $this->enabled, 'chatid' => $this->chatId, 'apiSet' => $this->token !== ''];
	}
}
