<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Providers;

use FreeSense\DynamicDns\Provider;
use FreeSense\DynamicDns\ProviderSession;
use FreeSense\DynamicDns\UpdateRequest;
use FreeSense\DynamicDns\UpdateResult;

/** Yandex PDD: the password is the PDD token; edit the record of the subdomain or add it. */
final readonly class YandexProvider implements Provider {
	private const string API = 'https://pddimp.yandex.ru/api2/admin/dns/';

	public function update(UpdateRequest $r, ProviderSession $session): UpdateResult {
		$headers = ['PddToken' => $r->password];
		$list = $session->request(self::API . 'list?domain=' . rawurlencode($r->domain), headers: $headers)->json();
		$record = array_find($list['records'] ?? [], static fn($row): bool => ($row['domain'] ?? null) === $r->domain
			&& ($row['subdomain'] ?? null) === $r->host && ($row['type'] ?? null) === $r->recordType());
		$body = ['domain' => $r->domain, 'subdomain' => $r->host, 'content' => $r->address, 'type' => $r->recordType()];
		if (is_array($record)) $body['record_id'] = $record['record_id'];
		if ((int)$r->ttl > 0) $body['ttl'] = (int)$r->ttl;
		$answer = $session->request(self::API . (is_array($record) ? 'edit' : 'add'), 'POST',
			$headers + ['Content-Type' => 'application/x-www-form-urlencoded'], http_build_query($body))->json();
		if (($answer['success'] ?? '') === 'ok') return UpdateResult::success();
		$error = $answer['error'] ?? null;
		return UpdateResult::failure(is_string($error) && preg_match('/\A[a-z_]{1,64}\z/', $error) === 1 ? "Yandex error: $error."
			: 'Yandex refused the update.');
	}
}
