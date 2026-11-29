<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Providers;

use FreeSense\DynamicDns\Net\HttpResponse;
use FreeSense\DynamicDns\Provider;
use FreeSense\DynamicDns\ProviderSession;
use FreeSense\DynamicDns\UpdateRequest;
use FreeSense\DynamicDns\UpdateResult;

/** Linode API v4: find the domain and record, then change or create the record. The password is a personal access token. */
final readonly class LinodeProvider implements Provider {
	private const string API = 'https://api.linode.com/v4';

	public function update(UpdateRequest $r, ProviderSession $session): UpdateResult {
		$headers = ['Accept' => 'application/json', 'Content-Type' => 'application/json', 'Authorization' => 'Bearer ' . $r->password];
		$name = $r->host === '@' ? '' : $r->host;
		$domains = $session->request(self::API . '/domains?page_size=500', headers: $headers);
		if ($domains->status !== 200) return self::refused($domains);
		$domain = array_find($domains->json()['data'] ?? [], static fn($row): bool => ($row['domain'] ?? null) === $r->domain)['id'] ?? null;
		if (!is_int($domain)) return UpdateResult::failure('No domain ID for the domain.');
		$records = self::API . "/domains/$domain/records";
		$list = $session->request($records . '?page_size=500', headers: $headers);
		if ($list->status !== 200) return self::refused($list);
		$record = array_find($list->json()['data'] ?? [],
			static fn($row): bool => ($row['type'] ?? null) === $r->recordType() && ($row['name'] ?? null) === $name);
		$body = ['type' => $r->recordType(), 'name' => $name, 'target' => $r->address, 'ttl_sec' => (int)$r->ttl];
		$response = $session->request(is_array($record) ? $records . '/' . (int)$record['id'] : $records, is_array($record) ? 'PUT' : 'POST',
			$headers, json_encode($body, JSON_THROW_ON_ERROR));
		return $response->status === 200 && isset($response->json()['id']) ? UpdateResult::success() : self::refused($response);
	}

	private static function refused(HttpResponse $response): UpdateResult {
		if ($response->status === 401) return UpdateResult::failure('User authorization failed.');
		$reason = $response->json()['errors'][0]['reason'] ?? null;
		return UpdateResult::failure(is_string($reason) ? $reason : "Linode refused the update (HTTP {$response->status}).");
	}
}
