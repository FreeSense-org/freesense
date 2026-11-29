<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Providers;

use FreeSense\DynamicDns\Provider;
use FreeSense\DynamicDns\ProviderSession;
use FreeSense\DynamicDns\UpdateRequest;
use FreeSense\DynamicDns\UpdateResult;

/**
 * Azure DNS: "Zone ID" is the resource ID of the DNS zone, the user name the application ID and the password its client
 * secret. The tenant is read from the management API's authentication challenge.
 */
final readonly class AzureProvider implements Provider {
	private const string MANAGEMENT = 'https://management.azure.com';

	public function update(UpdateRequest $r, ProviderSession $session): UpdateResult {
		$resource = '/' . trim(trim($r->zoneId), '/');
		if (preg_match('~\A(?:/[A-Za-z0-9._()-]{1,200}){2,12}\z~', $resource) !== 1
			|| preg_match('~\A/subscriptions/([A-Za-z0-9-]+)/~i', $resource, $subscription) !== 1) {
			throw new ProviderError('Subscription ID not found in the resource ID.');
		}
		$challenge = $session->request(self::MANAGEMENT . '/subscriptions/' . $subscription[1] . '?api-version=2016-09-01');
		if (preg_match('~authorization_uri="https://login\.(?:windows\.net|microsoftonline\.com)/([A-Za-z0-9.-]+)~i', $challenge->headers, $tenant) !== 1) {
			throw new ProviderError('Tenant ID not found.');
		}
		$token = $session->request('https://login.microsoftonline.com/' . $tenant[1] . '/oauth2/token', 'POST',
			['Content-Type' => 'application/x-www-form-urlencoded'], http_build_query(['resource' => 'https://management.core.windows.net/',
			'grant_type' => 'client_credentials', 'client_id' => $r->username, 'client_secret' => $r->password]))->json()['access_token'] ?? null;
		if (!is_string($token) || preg_match('/\A[A-Za-z0-9._~+\/=-]+\z/', $token) !== 1) {
			throw new ProviderError('No valid bearer token: check the application ID and client secret.');
		}
		$type = $r->recordType();
		$records = $r->family === 6 ? ['AAAARecords' => [['ipv6Address' => $r->address]]] : ['ARecords' => [['ipv4Address' => $r->address]]];
		$response = $session->request(self::MANAGEMENT . $resource . "/$type/" . rawurlencode($r->host) . '?api-version=2017-09-01', 'PUT',
			['Accept' => 'application/json', 'Content-Type' => 'application/json', 'Authorization' => 'Bearer ' . $token],
			json_encode(['properties' => ['TTL' => (int)$r->ttl > 0 ? (int)$r->ttl : 3600] + $records], JSON_THROW_ON_ERROR));
		if (in_array($response->status, [200, 201], true)) return UpdateResult::success();
		return UpdateResult::failure($response->status === 401 ? 'User authorization failed.' : "Azure refused the update (HTTP {$response->status}).");
	}
}
