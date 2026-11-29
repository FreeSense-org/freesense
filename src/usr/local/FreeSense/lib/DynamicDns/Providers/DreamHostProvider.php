<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Providers;

use FreeSense\DynamicDns\Provider;
use FreeSense\DynamicDns\ProviderSession;
use FreeSense\DynamicDns\UpdateRequest;
use FreeSense\DynamicDns\UpdateResult;

/** DreamHost cannot change a record in place: remove the editable records of the host, then add the new address. */
final readonly class DreamHostProvider implements Provider {
	private const string API = 'https://api.dreamhost.com/';

	public function update(UpdateRequest $r, ProviderSession $session): UpdateResult {
		$list = self::call($session, $r, ['cmd' => 'dns-list_records']);
		if (($list['result'] ?? '') !== 'success') {
			return UpdateResult::failure('DreamHost did not list the records: ' . self::reason($list));
		}
		foreach (is_array($list['data'] ?? null) ? $list['data'] : [] as $row) {
			if (($row['record'] ?? null) !== $r->host || ($row['type'] ?? null) !== $r->recordType() || (string)($row['editable'] ?? '1') === '0') {
				continue;
			}
			$removed = self::call($session, $r, ['cmd' => 'dns-remove_record', 'record' => $r->host, 'type' => $r->recordType(),
				'value' => (string)($row['value'] ?? '')]);
			if (($removed['result'] ?? '') !== 'success') {
				return UpdateResult::failure('DreamHost did not remove the old record: ' . self::reason($removed));
			}
		}
		$added = self::call($session, $r, ['cmd' => 'dns-add_record', 'record' => $r->host, 'type' => $r->recordType(), 'value' => $r->address,
			'comment' => 'Updated by FreeSense:' . $r->username . ' on ' . date('c')]);
		return ($added['result'] ?? '') === 'success' ? UpdateResult::success()
			: UpdateResult::failure('DreamHost refused the new record: ' . self::reason($added));
	}

	/** @param array<string,string> $values */
	private static function call(ProviderSession $session, UpdateRequest $r, array $values): array {
		return $session->request(self::API, 'POST', ['Content-Type' => 'application/x-www-form-urlencoded'],
			http_build_query($values + ['key' => $r->password, 'format' => 'json', 'unique_id' => bin2hex(random_bytes(8))]))->json();
	}

	private static function reason(array $answer): string {
		return is_string($answer['data'] ?? null) ? $answer['data'] : 'unknown response';
	}
}
