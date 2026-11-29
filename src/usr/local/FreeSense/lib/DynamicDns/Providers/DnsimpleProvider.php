<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Providers;

use FreeSense\DynamicDns\Provider;
use FreeSense\DynamicDns\ProviderSession;
use FreeSense\DynamicDns\UpdateRequest;
use FreeSense\DynamicDns\UpdateResult;

/** DNSimple v2: the user name is the account ID, the host name the zone and "Zone ID" the record ID (which must exist). */
final readonly class DnsimpleProvider implements Provider {
	public function update(UpdateRequest $r, ProviderSession $session): UpdateResult {
		if ($r->zoneId === '') throw new ProviderError('Enter the record ID in Zone ID.');
		$body = ['content' => $r->address];
		if ((int)$r->ttl > 0) $body['ttl'] = (int)$r->ttl;
		$response = $session->request('https://api.dnsimple.com/v2/' . rawurlencode($r->username) . '/zones/' . rawurlencode($r->host)
			. '/records/' . rawurlencode($r->zoneId), 'PATCH',
			['Accept' => 'application/json', 'Content-Type' => 'application/json', 'Authorization' => 'Bearer ' . $r->password],
			json_encode($body, JSON_THROW_ON_ERROR));
		if ($response->status === 200) return UpdateResult::success();
		$answer = $response->json();
		return UpdateResult::failure(is_string($answer['message'] ?? null) ? $answer['message']
			: "DNSimple refused the update (HTTP {$response->status}).");
	}
}
