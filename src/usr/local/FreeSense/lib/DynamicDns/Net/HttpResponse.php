<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Net;

/** The answer of a provider. `error` is set when no answer arrived at all (connection, certificate or timeout). */
final readonly class HttpResponse {
	/** @param list<string> $cookies `name=value` pairs the server set */
	public function __construct(public int $status, public string $body, public array $cookies = [], public string $finalUrl = '',
		public string $error = '', public string $headers = '') {}

	/** @return array<mixed> the decoded JSON body, empty when it is no JSON object or list */
	public function json(): array {
		$value = json_decode($this->body, true);
		return is_array($value) ? $value : [];
	}
}
