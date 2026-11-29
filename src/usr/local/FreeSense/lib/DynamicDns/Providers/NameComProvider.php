<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Providers;

use FreeSense\DynamicDns\Provider;
use FreeSense\DynamicDns\ProviderSession;
use FreeSense\DynamicDns\UpdateRequest;
use FreeSense\DynamicDns\UpdateResult;

/** Name.com API v4: change the existing record or create it. An empty host name is the domain itself. */
final readonly class NameComProvider implements Provider {
	public function update(UpdateRequest $r, ProviderSession $session): UpdateResult {
		$records = 'https://api.name.com/v4/domains/' . rawurlencode($r->domain) . '/records';
		$auth = [$r->username, $r->password];
		$host = $r->host === '@' ? '' : $r->host;
		$list = $session->request($records . '?perPage=1000', auth: $auth);
		if ($list->status !== 200) return UpdateResult::failure("Name.com refused the request (HTTP {$list->status}).");
		$data = $list->json();
		$record = array_find($data['records'] ?? [], static fn($row): bool => ($row['domainName'] ?? null) === $r->domain
			&& (string)($row['host'] ?? '') === $host && ($row['type'] ?? null) === $r->recordType());
		if ($record === null && !empty($data['nextPage'])) {
			return UpdateResult::failure('More than 1000 DNS records: paging is not supported.');
		}
		$ttl = (int)$r->ttl > 0 ? (int)$r->ttl : (int)($record['ttl'] ?? 0);
		$response = $session->request(is_array($record) ? $records . '/' . (int)$record['id'] : $records, is_array($record) ? 'PUT' : 'POST',
			['Content-Type' => 'application/json'], json_encode(['host' => $host, 'type' => $r->recordType(), 'answer' => $r->address,
			'ttl' => max($ttl, 300)], JSON_THROW_ON_ERROR), $auth);
		return $response->status === 200 ? UpdateResult::success()
			: UpdateResult::failure("Name.com refused the update (HTTP {$response->status}).");
	}
}
