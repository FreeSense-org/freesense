<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications;

/** One event to announce. Text is cleaned once here so no channel has to defend against control characters again. */
final readonly class Notice {
	public const int MAX_SUBJECT_BYTES = 200;
	public const int MAX_BODY_BYTES = 16384;

	public const string DEFAULT_SOURCE = 'system';
	private const string URL_PATTERN = '~\A/(?!/)[A-Za-z0-9_./?=&%-]{0,199}\z~';

	private function __construct(public Severity $severity, public string $subject, public string $body, public int $createdAt,
		public string $source, public string $url) {}

	/**
	 * @param string $source stable lower-case slug of the component that raised the event (anything else becomes "system")
	 * @param string $url local page path that explains the event; any other value is dropped
	 */
	public static function create(Severity $severity, string $subject, string $body, int $createdAt, string $source = self::DEFAULT_SOURCE, string $url = ''): self {
		$subject = trim((string)preg_replace('/[\p{C}\p{Z}]+/u', ' ', self::utf8($subject)));
		$body = (string)preg_replace('/[^\P{C}\n\t]/u', '', str_replace(["\r\n", "\r"], "\n", self::utf8($body)));
		return new self($severity, self::cut($subject === '' ? 'Notification' : $subject, self::MAX_SUBJECT_BYTES),
			self::cut(trim($body), self::MAX_BODY_BYTES), $createdAt,
			preg_match('/\A[a-z][a-z0-9-]{0,31}\z/', $source) === 1 ? $source : self::DEFAULT_SOURCE,
			preg_match(self::URL_PATTERN, $url) === 1 ? $url : '');
	}

	/** Identity used to hold back an immediate repeat. */
	public function fingerprint(): string {
		return hash('sha256', $this->severity->value . "\0" . $this->subject . "\0" . $this->body);
	}

	private static function utf8(string $text): string {
		if (preg_match('//u', $text) === 1) return $text;
		return Utf8Text::scrub($text);
	}

	private static function cut(string $text, int $bytes): string {
		if (strlen($text) <= $bytes) return $text;
		$text = substr($text, 0, $bytes - 3);
		while ($text !== '' && preg_match('//u', $text) !== 1) $text = substr($text, 0, -1);
		return $text . '...';
	}
}
