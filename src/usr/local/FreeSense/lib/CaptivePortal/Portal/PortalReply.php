<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Portal;

/** One answer to a portal client: a status, headers without client controlled line breaks, and the body. */
final readonly class PortalReply {
	/** @param array<string,string> $headers */
	public function __construct(public int $status, public array $headers = [], public string $body = '') {}

	public static function redirect(string $url): self {
		return new self(302, ['Location' => (string)preg_replace('/[\x00-\x20\x7F]/', '', $url)]);
	}

	/** A page of our own: no scripts, forms only back to the portal. */
	public static function page(string $html): self {
		return new self(200, ['Content-Type' => 'text/html; charset=utf-8',
			'Content-Security-Policy' => "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"], $html);
	}

	/** An operator's page keeps its own scripts and styles; it lives on the portal's origin only. */
	public static function custom(string $html): self {
		return new self(200, ['Content-Type' => 'text/html; charset=utf-8'], $html);
	}

	public static function text(string $message, int $status = 200): self {
		return new self($status, ['Content-Type' => 'text/plain; charset=utf-8'], $message . "\n");
	}

	/** The CGI form of the reply. */
	public function render(): string {
		$reason = match ($this->status) { 200 => 'OK', 302 => 'Found', 400 => 'Bad Request', 403 => 'Forbidden', 405 => 'Method Not Allowed',
			429 => 'Too Many Requests', default => 'Service Unavailable' };
		$text = "Status: {$this->status} $reason\r\n";
		foreach ($this->headers + ['Content-Type' => 'text/plain', 'Cache-Control' => 'no-store', 'X-Frame-Options' => 'DENY',
			'X-Content-Type-Options' => 'nosniff', 'Referrer-Policy' => 'no-referrer'] as $name => $value) {
			$text .= "$name: " . preg_replace('/[\r\n\0]/', '', $value) . "\r\n";
		}
		return "$text\r\n{$this->body}";
	}
}
