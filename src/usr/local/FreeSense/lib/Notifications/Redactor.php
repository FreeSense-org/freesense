<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications;

/** Replaces every stored secret in a text that may be shown or logged. */
final readonly class Redactor {
	/** @var list<string> */
	private array $secrets;

	public function __construct(string ...$secrets) {
		$this->secrets = array_values(array_filter($secrets, static fn(string $secret): bool => strlen($secret) >= 4));
	}

	/** Also removes control characters and bounds the length, because the text often comes from a remote server. */
	public function clean(string $text, int $maxBytes = 160): string {
		foreach ($this->secrets as $secret) {
			$text = str_replace([$secret, rawurlencode($secret), base64_encode($secret)], '***', $text);
		}
		if (preg_match('//u', $text) !== 1) $text = Utf8Text::scrub($text);
		$text = trim((string)preg_replace('/[\p{C}\p{Z}]+/u', ' ', $text));
		if (strlen($text) > $maxBytes) {
			$text = substr($text, 0, $maxBytes - 3);
			while ($text !== '' && preg_match('//u', $text) !== 1) $text = substr($text, 0, -1);
			$text .= '...';
		}
		return $text;
	}
}
