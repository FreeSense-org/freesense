<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Channels;

use FreeSense\Notifications\ConfigSection;
use FreeSense\Notifications\Https\TargetPolicy;
use DOMDocument;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * Generic webhook settings (`notifications/webhook`: enabled, url, allowprivate). This replaces the Slack channel of the
 * pinned release; the Slack elements stay in the configuration untouched. The address is a secret and is write-only.
 */
final readonly class WebhookSettings {
	public function __construct(public bool $enabled, public string $url, public bool $allowPrivate) {}

	public static function read(DOMDocument $document): self {
		$section = ConfigSection::find($document, 'notifications', 'webhook');
		return new self($section->flag('enabled'), trim($section->text('url') ?? ''), $section->flag('allowprivate'));
	}

	public static function fromFields(array $values, self $current): self {
		$url = array_key_exists('webhookurl', $values) ? $values['webhookurl'] : $current->url;
		$allow = $values['webhook_allow_private'];
		if ($url !== '') {
			try {
				$target = WebhookUrl::parse($url);
			} catch (InvalidArgumentException $error) {
				throw new InvalidField('webhookurl', $error->getMessage());
			}
			if ($target->literal && !$allow && TargetPolicy::refuses($target->host, false)) {
				throw new InvalidField('webhookurl', 'This address is on a private or local network. Allow private network targets to use it.');
			}
		}
		if ($values['enable_webhook'] && $url === '') {
			throw new InvalidField('webhookurl', 'Enter the webhook address to enable webhook notifications.');
		}
		return new self($values['enable_webhook'], $url, $allow);
	}

	public function usable(): bool {
		return $this->url !== '';
	}

	/** The host (and port) only, for display next to the write-only field. */
	public function host(): string {
		try {
			return WebhookUrl::parse($this->url)->describe();
		} catch (InvalidArgumentException) {
			return '';
		}
	}

	public function write(DOMDocument $document): void {
		if (!$this->enabled && $this->url === '' && !$this->allowPrivate && !ConfigSection::find($document, 'notifications', 'webhook')->exists()) return;
		$section = ConfigSection::create($document, 'notifications', 'webhook');
		$section->setFlag('enabled', $this->enabled);
		$section->setOrRemove('url', $this->url);
		$section->setFlag('allowprivate', $this->allowPrivate);
	}

	public function view(): array {
		return ['enable_webhook' => $this->enabled, 'webhookurlSet' => $this->url !== '', 'webhookhost' => $this->host(),
			'webhook_allow_private' => $this->allowPrivate];
	}
}
