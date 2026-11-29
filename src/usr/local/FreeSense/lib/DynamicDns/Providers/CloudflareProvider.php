<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Providers;

use FreeSense\DynamicDns\Provider;
use FreeSense\DynamicDns\ProviderSession;
use FreeSense\DynamicDns\UpdateRequest;
use FreeSense\DynamicDns\UpdateResult;

/**
 * Cloudflare v4 API. A user name with "@" is the account e-mail used with the Global API Key; any other user name is a zone
 * ID used with an API token; without a user name the token also looks the zone up. The record must exist.
 */
final readonly class CloudflareProvider implements Provider {
	private const string API = 'https://api.cloudflare.com/client/v4';

	public function update(UpdateRequest $r, ProviderSession $session): UpdateResult {
		$email = str_contains($r->username, '@');
		$headers = ($email ? ['X-Auth-Email' => $r->username, 'X-Auth-Key' => $r->password]
			: ['Authorization' => 'Bearer ' . $r->password]) + ['Content-Type' => 'application/json'];
		$zone = $r->username;
		if ($r->username === '' || $email) {
			$found = $session->request(self::API . '/zones/?name=' . rawurlencode($r->domain), headers: $headers)->json();
			$zone = (string)($found['result'][0]['id'] ?? '');
			if ($zone === '') return self::refused($found, 'The zone was not found, check the domain name and credentials.');
		}
		$name = ltrim($r->fqdn(), '@.');
		$records = self::API . '/zones/' . rawurlencode($zone) . '/dns_records';
		$found = $session->request($records . '?name=' . rawurlencode($name) . '&type=' . $r->recordType(), headers: $headers)->json();
		$record = (string)($found['result'][0]['id'] ?? '');
		if ($record === '') return self::refused($found, 'The record was not found, check the host name.');
		$answer = $session->request($records . '/' . rawurlencode($record), 'PUT', $headers, json_encode([
			'content' => $r->address, 'type' => $r->recordType(), 'proxied' => $r->proxied, 'name' => str_replace(' ', '', $r->host),
			'ttl' => (int)$r->ttl > 0 ? (int)$r->ttl : 1,
		], JSON_THROW_ON_ERROR))->json();
		return ($answer['success'] ?? false) === true ? UpdateResult::success() : self::refused($answer, 'Cloudflare refused the update.');
	}

	private static function refused(array $answer, string $fallback): UpdateResult {
		$error = $answer['errors'][0] ?? null;
		if (($error['code'] ?? null) === 9103) {
			return UpdateResult::failure('Invalid credentials: use the API Key or an API token as the password.');
		}
		return UpdateResult::failure(is_string($error['message'] ?? null) ? $error['message'] : $fallback);
	}
}
