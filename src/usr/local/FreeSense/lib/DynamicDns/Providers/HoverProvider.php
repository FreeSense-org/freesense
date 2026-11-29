<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Providers;

use FreeSense\DynamicDns\Provider;
use FreeSense\DynamicDns\ProviderSession;
use FreeSense\DynamicDns\UpdateRequest;
use FreeSense\DynamicDns\UpdateResult;

/** Hover: sign in for a session cookie, find the A record of the host and change it. */
final readonly class HoverProvider implements Provider {
	private const string API = 'https://www.hover.com/api';

	public function update(UpdateRequest $r, ProviderSession $session): UpdateResult {
		$form = ['Content-Type' => 'application/x-www-form-urlencoded'];
		$login = $session->request(self::API . '/login', 'POST', $form,
			http_build_query(['username' => $r->username, 'password' => $r->password]));
		if ($login->cookies === []) return UpdateResult::failure('Hover did not accept the sign-in.');
		$cookie = implode('; ', $login->cookies);
		$list = $session->request(self::API . '/dns', cookie: $cookie)->json();
		$id = null;
		foreach ($list['domains'] ?? [] as $domain) {
			if (($domain['domain_name'] ?? null) !== $r->domain) continue;
			foreach ($domain['entries'] ?? [] as $entry) {
				if (($entry['name'] ?? null) === $r->host && ($entry['type'] ?? null) === 'A') $id = (string)$entry['id'];
			}
		}
		if ($id === null || preg_match('/\A[A-Za-z0-9_-]{1,64}\z/', $id) !== 1) return UpdateResult::failure('The A record of the host was not found.');
		$answer = $session->request(self::API . "/dns/$id", 'PUT', $form, http_build_query(['content' => $r->address]), cookie: $cookie)->json();
		return ($answer['succeeded'] ?? false) === true ? UpdateResult::success() : UpdateResult::failure('Hover refused the update.');
	}
}
