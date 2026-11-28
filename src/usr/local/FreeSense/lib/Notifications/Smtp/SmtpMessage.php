<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Smtp;

use FreeSense\Notifications\Utf8Text;
use DateTimeImmutable;
use DateTimeZone;
use InvalidArgumentException;

/**
 * A plain-text message ready for DATA. Addresses are parsed by SmtpAddress, the subject is encoded as RFC 2047 words
 * after control characters are removed, and the body is quoted-printable, so no value can add a header or end the data early.
 */
final readonly class SmtpMessage {
	public string $from;
	public string $to;

	private function __construct(string $from, string $to, private string $subject, private string $body, private DateTimeImmutable $date,
		private string $messageId) {
		$this->from = SmtpAddress::parse($from)->value;
		$this->to = SmtpAddress::parse($to)->value;
	}

	/** @throws InvalidArgumentException when an address or the message id is not plain */
	public static function create(string $from, string $to, string $subject, string $body, DateTimeImmutable $date, string $messageId): self {
		if (preg_match('/\A[A-Za-z0-9.]{8,64}@[A-Za-z0-9.-]{1,253}\z/D', $messageId) !== 1) {
			throw new InvalidArgumentException('Invalid message id.');
		}
		return new self($from, $to, $subject, $body, $date, $messageId);
	}

	/** The message as sent after DATA, with CRLF line endings and without the final terminator. */
	public function render(): string {
		$headers = [
			'Date: ' . $this->date->setTimezone(new DateTimeZone('UTC'))->format('D, d M Y H:i:s') . ' +0000',
			'From: ' . $this->from,
			'To: ' . $this->to,
			'Subject: ' . self::encodeHeader($this->subject),
			'Message-ID: <' . $this->messageId . '>',
			'MIME-Version: 1.0',
			'Auto-Submitted: auto-generated',
			'Content-Type: text/plain; charset=UTF-8',
			'Content-Transfer-Encoding: quoted-printable',
		];
		return implode("\r\n", $headers) . "\r\n\r\n" . quoted_printable_encode(str_replace(["\r\n", "\r", "\n"], "\r\n", $this->body));
	}

	/** Visible ASCII stays as it is; anything else becomes UTF-8 encoded words that never split a character. */
	public static function encodeHeader(string $text): string {
		$text = trim((string)preg_replace('/[\x00-\x1f\x7f]+/', ' ', $text));
		if (preg_match('//u', $text) !== 1) {
			$text = Utf8Text::scrub($text);
		}
		if (preg_match('/\A[\x20-\x7e]*\z/', $text) === 1 && !str_contains($text, '=?')) {
			return $text;
		}
		$words = [];
		$current = '';
		foreach (preg_split('//u', $text, -1, PREG_SPLIT_NO_EMPTY) ?: [] as $character) {
			if (strlen($current) + strlen($character) > 45) {
				$words[] = $current;
				$current = '';
			}
			$current .= $character;
		}
		if ($current !== '') {
			$words[] = $current;
		}
		return implode("\r\n ", array_map(static fn(string $word): string => '=?UTF-8?B?' . base64_encode($word) . '?=', $words));
	}
}
