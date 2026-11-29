<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Providers;

use FreeSense\DynamicDns\Provider;
use FreeSense\DynamicDns\ProviderSession;
use FreeSense\DynamicDns\UpdateRequest;
use FreeSense\DynamicDns\UpdateResult;

/** DigitalOcean API v2: update the matching record, or create it. The record list is paged. */
final readonly class DigitalOceanProvider implements Provider {
	private const string API = 'https://api.digitalocean.com/v2/domains/';

	public function update(UpdateRequest $r, ProviderSession $session): UpdateResult {
		$headers = ['Authorization' => 'Bearer ' . $r->password, 'Content-Type' => 'application/json'];
		$records = self::API . rawurlencode($r->domain) . '/records';
		$next = $records . '?per_page=200';
		$id = null;
		for ($page = 0; $next !== '' && $id === null && $page < 50; $page++) {
			$response = $session->request($next, headers: $headers);
			if ($response->status !== 200) return self::refused($response->status);
			$data = $response->json();
			foreach ($data['domain_records'] ?? [] as $record) {
				if (($record['name'] ?? null) === $r->host && ($record['type'] ?? null) === $r->recordType()) {
					$id = (int)$record['id'];
					break;
				}
			}
			$next = (string)($data['links']['pages']['next'] ?? '');
			// Follow only the API itself: the address carries the token.
			if (!str_starts_with($next, self::API)) $next = '';
		}
		$body = ['type' => $r->recordType(), 'name' => $r->host, 'data' => $r->address];
		if ((int)$r->ttl > 0) $body['ttl'] = (int)$r->ttl;
		$response = $session->request($id === null ? $records : "$records/$id", $id === null ? 'POST' : 'PUT', $headers,
			json_encode($body, JSON_THROW_ON_ERROR));
		return in_array($response->status, [200, 201], true) ? UpdateResult::success() : self::refused($response->status);
	}

	private static function refused(int $status): UpdateResult {
		return UpdateResult::failure($status === 401 ? 'User authorization failed.' : "DigitalOcean refused the update (HTTP $status).");
	}
}
