<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Providers;

use FreeSense\DynamicDns\Provider;
use FreeSense\DynamicDns\ProviderSession;
use FreeSense\DynamicDns\UpdateRequest;
use FreeSense\DynamicDns\UpdateResult;

/** Porkbun API v3: the user name is the API key and the password the secret key. */
final readonly class PorkbunProvider implements Provider {
	private const string API = 'https://api.porkbun.com/api/json/v3/dns/';

	public function update(UpdateRequest $r, ProviderSession $session): UpdateResult {
		$keys = ['apikey' => $r->username, 'secretapikey' => $r->password];
		$apex = $r->host === '@' || $r->host === '';
		$domain = rawurlencode($r->domain);
		$list = $session->request(self::API . "retrieve/$domain", 'POST', ['Content-Type' => 'application/json'],
			json_encode($keys, JSON_THROW_ON_ERROR));
		$data = $list->json();
		if ($list->status !== 200 || !is_array($data['records'] ?? null)) {
			return UpdateResult::failure(self::reason($data, $list->status));
		}
		$wanted = $apex ? $r->domain : $r->host . '.' . $r->domain;
		$record = array_find($data['records'], static fn($row): bool => ($row['name'] ?? null) === $wanted && ($row['type'] ?? null) === $r->recordType());
		$body = $keys + ['name' => $apex ? '' : $r->host, 'type' => $r->recordType(), 'content' => $r->address];
		if ((int)$r->ttl > 0) $body['ttl'] = (string)(int)$r->ttl;
		$response = $session->request(self::API . (is_array($record) ? "edit/$domain/" . rawurlencode((string)$record['id']) : "create/$domain"),
			'POST', ['Content-Type' => 'application/json'], json_encode($body, JSON_THROW_ON_ERROR));
		$answer = $response->json();
		return ($answer['status'] ?? '') === 'SUCCESS' ? UpdateResult::success() : UpdateResult::failure(self::reason($answer, $response->status));
	}

	private static function reason(array $answer, int $status): string {
		return is_string($answer['message'] ?? null) ? $answer['message'] : "Porkbun refused the request (HTTP $status).";
	}
}
