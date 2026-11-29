<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Providers;

use FreeSense\DynamicDns\Provider;
use FreeSense\DynamicDns\ProviderSession;
use FreeSense\DynamicDns\UpdateRequest;
use FreeSense\DynamicDns\UpdateResult;

/** Mythic Beasts DNS API v2. */
final readonly class MythicBeastsProvider implements Provider {
	public function update(UpdateRequest $r, ProviderSession $session): UpdateResult {
		$response = $session->request('https://api.mythic-beasts.com/dns/v2/zones/' . rawurlencode($r->domain) . '/records/'
			. rawurlencode($r->host) . '/' . $r->recordType(), 'POST', ['Content-Type' => 'application/x-www-form-urlencoded'],
			http_build_query(['data' => $r->address]), [$r->username, $r->password]);
		$message = $response->json()['message'] ?? null;
		if ($response->status === 200 && (!is_string($message) || preg_match('/\A[0-9]+ records? (added|updated)/', $message) === 1)) {
			return UpdateResult::success();
		}
		return UpdateResult::failure(is_string($message) ? $message : "Mythic Beasts refused the update (HTTP {$response->status}).");
	}
}
