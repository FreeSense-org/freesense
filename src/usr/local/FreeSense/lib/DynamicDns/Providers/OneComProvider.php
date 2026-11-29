<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Providers;

use FreeSense\DynamicDns\Provider;
use FreeSense\DynamicDns\ProviderSession;
use FreeSense\DynamicDns\UpdateRequest;
use FreeSense\DynamicDns\UpdateResult;

/** One.com has no public API: sign in to the control panel as 1.2 did and change the custom record of the host. */
final readonly class OneComProvider implements Provider {
	private const string PANEL = 'https://www.one.com/admin/';

	public function update(UpdateRequest $r, ProviderSession $session): UpdateResult {
		$start = $session->request(self::PANEL, followRedirects: true);
		$loginUrl = $start->finalUrl;
		// The password goes only to a one.com sign-in address reached over HTTPS.
		if (preg_match('~\Ahttps://(?:[a-z0-9-]+\.)*one\.com/~i', $loginUrl) !== 1) return UpdateResult::failure('The One.com sign-in page was not found.');
		$login = $session->request($loginUrl, 'POST', ['Content-Type' => 'application/x-www-form-urlencoded'],
			http_build_query(['username' => $r->username, 'password' => $r->password, 'credentialId' => '']),
			cookie: implode('; ', $start->cookies) ?: null);
		$cookie = implode('; ', $login->cookies ?: $start->cookies);
		if ($cookie === '') return UpdateResult::failure('One.com did not accept the sign-in.');
		$records = self::PANEL . 'api/domains/' . rawurlencode($r->domain) . '/dns/custom_records';
		$list = $session->request($records, cookie: $cookie)->json();
		$id = null;
		foreach ($list['result']['data'] ?? [] as $row) {
			if (($row['attributes']['prefix'] ?? null) === $r->host) {
				$id = (string)($row['id'] ?? '');
				break;
			}
		}
		if ($id === null || preg_match('/\A[A-Za-z0-9_-]{1,64}\z/', $id) !== 1) return UpdateResult::failure('Could not find the host name record.');
		$response = $session->request("$records/$id", 'PATCH', ['Content-Type' => 'application/json'], json_encode(['type' => 'dns_service_records',
			'id' => $id, 'attributes' => ['type' => $r->recordType(), 'prefix' => $r->host, 'content' => $r->address,
			'ttl' => (int)$r->ttl > 0 ? (int)$r->ttl : 3800]], JSON_THROW_ON_ERROR), cookie: $cookie);
		return in_array($response->status, [200, 204], true) ? UpdateResult::success()
			: UpdateResult::failure("One.com refused the update (HTTP {$response->status}).");
	}
}
