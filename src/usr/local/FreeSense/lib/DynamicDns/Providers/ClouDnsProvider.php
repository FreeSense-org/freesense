<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Providers;

use FreeSense\DynamicDns\Provider;
use FreeSense\DynamicDns\ProviderSession;
use FreeSense\DynamicDns\UpdateRequest;
use FreeSense\DynamicDns\UpdateResult;

/** ClouDNS API: find the record ID of the host, then change it. */
final readonly class ClouDnsProvider implements Provider {
	public function update(UpdateRequest $r, ProviderSession $session): UpdateResult {
		$account = ['auth-id' => $r->username, 'auth-password' => $r->password, 'domain-name' => $r->domain];
		$form = ['Content-Type' => 'application/x-www-form-urlencoded'];
		$found = $session->request('https://api.cloudns.net/dns/records.json', 'POST', $form,
			http_build_query($account + ['host' => $r->host, 'type' => 'a']))->json();
		$id = array_key_first($found);
		if (!is_int($id)) {
			return UpdateResult::failure((string)($found['statusDescription'] ?? 'The record was not found.'));
		}
		$answer = $session->request('https://api.cloudns.net/dns/mod-record.json', 'POST', $form,
			http_build_query($account + ['record-id' => $id, 'host' => $r->host, 'record' => $r->address, 'ttl' => $r->ttl]))->json();
		return ($answer['status'] ?? '') === 'Success' ? UpdateResult::success()
			: UpdateResult::failure((string)($answer['statusDescription'] ?? 'ClouDNS refused the update.'));
	}
}
