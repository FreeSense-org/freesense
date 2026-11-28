<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\ManagementRoute;
use FreeSense\Notifications\NoticeInbox;

/** The read side of the notice centre behind the bell: the list and the cheap count the badge polls. */
final class NoticeView {
	public const string PATH = '/api/v1/notices';
	public const string COUNT_PATH = '/api/v1/notices/count';

	public static function read(ManagementRoute $route, NoticeInbox $inbox): ManagementResponse {
		if ($route === ManagementRoute::NoticeCount) {
			return new ManagementResponse(200, ['data' => $inbox->counts()]);
		}
		$items = array_map(static fn(array $record): array => array_diff_key($record, ['last' => 0]) + ['updated' => $record['last']], $inbox->list());
		$unread = count(array_filter($items, static fn(array $item): bool => !$item['read']));
		return new ManagementResponse(200, ['data' => ['items' => $items, 'unread' => $unread, 'total' => count($items)]]);
	}
}
