<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Providers;

use FreeSense\DynamicDns\Provider;
use FreeSense\DynamicDns\ProviderSession;
use FreeSense\DynamicDns\UpdateRequest;
use FreeSense\DynamicDns\UpdateResult;

/** GoDaddy API: the user name is the API key and the password the API secret. */
final readonly class GoDaddyProvider implements Provider {
	public function update(UpdateRequest $r, ProviderSession $session): UpdateResult {
		$record = ['data' => $r->address];
		if ((int)$r->ttl > 0) $record['ttl'] = (int)$r->ttl;
		$response = $session->request('https://api.godaddy.com/v1/domains/' . rawurlencode($r->domain) . '/records/' . $r->recordType()
			. '/' . rawurlencode($r->host), 'PUT', ['Accept' => 'application/json', 'Content-Type' => 'application/json',
			'Authorization' => 'sso-key ' . $r->username . ':' . $r->password], json_encode([$record], JSON_THROW_ON_ERROR));
		if ($response->status === 200) return UpdateResult::success();
		$answer = $response->json();
		return UpdateResult::failure(is_string($answer['message'] ?? null) ? $answer['message']
			: "GoDaddy refused the update (HTTP {$response->status}).");
	}
}
