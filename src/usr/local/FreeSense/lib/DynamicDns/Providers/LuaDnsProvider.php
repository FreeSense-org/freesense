<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Providers;

use FreeSense\DynamicDns\Net\HttpResponse;
use FreeSense\DynamicDns\Provider;
use FreeSense\DynamicDns\ProviderSession;
use FreeSense\DynamicDns\UpdateRequest;
use FreeSense\DynamicDns\UpdateResult;

/** LuaDNS REST API: the record must exist; zone and record are looked up by name. */
final readonly class LuaDnsProvider implements Provider {
	private const string API = 'https://api.luadns.com/v1';

	public function update(UpdateRequest $r, ProviderSession $session): UpdateResult {
		$auth = [$r->username, $r->password];
		$headers = ['Accept' => 'application/json'];
		$zones = $session->request(self::API . '/zones', headers: $headers, auth: $auth);
		if ($zones->status !== 200) return self::refused($zones);
		$zone = array_find($zones->json(), static fn($row): bool => ($row['name'] ?? null) === $r->domain)['id'] ?? null;
		if (!is_int($zone)) return UpdateResult::failure('Could not find the zone.');
		$records = $session->request(self::API . "/zones/$zone/records", headers: $headers, auth: $auth);
		if ($records->status !== 200) return self::refused($records);
		$name = ltrim($r->fqdn(), '@.') . '.';
		$id = array_find($records->json(),
			static fn($row): bool => ($row['type'] ?? null) === $r->recordType() && ($row['name'] ?? null) === $name)['id'] ?? null;
		if (!is_int($id)) return UpdateResult::failure('Could not find the record.');
		$response = $session->request(self::API . "/zones/$zone/records/$id", 'PUT', $headers, json_encode(['id' => $id, 'zone_id' => $zone,
			'name' => $name, 'type' => $r->recordType(), 'content' => $r->address, 'ttl' => (int)$r->ttl > 0 ? (int)$r->ttl : 3600],
			JSON_THROW_ON_ERROR), $auth);
		return $response->status === 200 ? UpdateResult::success() : self::refused($response);
	}

	private static function refused(HttpResponse $response): UpdateResult {
		$answer = $response->json();
		return UpdateResult::failure(is_string($answer['message'] ?? null) ? $answer['message']
			: "LuaDNS refused the request (HTTP {$response->status}).");
	}
}
