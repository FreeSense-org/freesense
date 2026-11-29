<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Providers;

use FreeSense\DynamicDns\Provider;
use FreeSense\DynamicDns\ProviderSession;
use FreeSense\DynamicDns\UpdateRequest;
use FreeSense\DynamicDns\UpdateResult;

/** Gandi LiveDNS: PUT creates or replaces the record set. */
final readonly class GandiProvider implements Provider {
	public function update(UpdateRequest $r, ProviderSession $session): UpdateResult {
		$body = ['rrset_values' => [$r->address]];
		if ((int)$r->ttl > 0) $body['rrset_ttl'] = (int)$r->ttl;
		$response = $session->request('https://api.gandi.net/v5/livedns/domains/' . rawurlencode($r->domain) . '/records/'
			. rawurlencode($r->host) . '/' . $r->recordType(), 'PUT',
			['Authorization' => 'Bearer ' . $r->password, 'Content-Type' => 'application/json'], json_encode($body, JSON_THROW_ON_ERROR));
		if (in_array($response->status, [200, 201], true)) return UpdateResult::success();
		return UpdateResult::failure($response->status === 401 ? 'User authorization failed.'
			: "Gandi refused the update (HTTP {$response->status}).");
	}
}
