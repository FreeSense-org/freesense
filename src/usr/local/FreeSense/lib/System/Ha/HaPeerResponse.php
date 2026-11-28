<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

/** A peer's HTTP answer and the SHA-256 fingerprint of the certificate it was served with. */
final readonly class HaPeerResponse {
	public function __construct(public int $status, public string $body, public string $fingerprint = '') {}

	/**
	 * Split a raw HTTP/1.x answer. A malformed status line is refused.
	 * @throws HaPeerFailure
	 */
	public static function parse(string $raw, string $fingerprint = ''): self {
		if (preg_match('/\AHTTP\/1\.[01] ([1-5][0-9]{2})[ \r]/', $raw, $match) !== 1) {
			throw new HaPeerFailure('bad_answer', 'The other firewall did not send a valid answer.');
		}
		$split = strpos($raw, "\r\n\r\n");
		return new self((int)$match[1], $split === false ? '' : substr($raw, $split + 4), $fingerprint);
	}

	/** @return array<string,mixed>|null the decoded JSON object, or null when the body is not one */
	public function json(): ?array {
		$data = json_decode($this->body, true, 64);
		return is_array($data) ? $data : null;
	}
}
