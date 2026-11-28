<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

/** What the sign-in page shows before anyone is authenticated. The message is plain text and stored Base64 encoded, as in 1.2. */
final readonly class LoginPage {
	public const int MAX_MESSAGE_BYTES = 4096;

	public function __construct(public bool $showHost = false, public bool $hideVersion = false, public string $message = '') {}

	public function flags(): array {
		return ['login_show_host' => $this->showHost, 'login_hide_version' => $this->hideVersion];
	}

	/** Decode the stored value. A damaged value reads as no message so the page stays usable. */
	public static function decode(?string $stored): string {
		if ($stored === null || $stored === '') return '';
		$text = base64_decode($stored, true);
		return $text === false || strlen($text) > self::MAX_MESSAGE_BYTES || preg_match('//u', $text) !== 1 ? '' : $text;
	}

	public function encoded(): string {
		return $this->message === '' ? '' : base64_encode($this->message);
	}
}
