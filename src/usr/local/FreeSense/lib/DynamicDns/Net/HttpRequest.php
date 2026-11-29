<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Net;

use InvalidArgumentException;

/** One HTTP or HTTPS request to a provider. The URL, headers and body can hold secrets: nothing prints them. */
final readonly class HttpRequest {
	/**
	 * @param array<string,string> $headers
	 * @param ?array{0:string,1:string} $auth user and password for HTTP authentication
	 */
	public function __construct(public string $url, public string $method = 'GET', public array $headers = [], public ?string $body = null,
		public ?array $auth = null, public bool $followRedirects = false, public ?string $cookie = null) {
		if (preg_match('#\Ahttps?://[^\s\x00-\x1f]+\z#i', $url) !== 1) {
			throw new InvalidArgumentException('The update address must start with http:// or https:// and contain no spaces.');
		}
		if (preg_match('/\A[A-Z]{3,7}\z/', $method) !== 1) {
			throw new InvalidArgumentException('Unsupported request method.');
		}
		foreach ([...array_keys($headers), ...array_values($headers), $cookie ?? ''] as $text) {
			if (preg_match('/[\r\n\x00]/', (string)$text) === 1) {
				throw new InvalidArgumentException('A credential contains a line break.');
			}
		}
	}
}
