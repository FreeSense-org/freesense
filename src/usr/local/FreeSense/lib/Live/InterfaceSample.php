<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Live;

use DOMDocument;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Network\Nic\NicStatusFactory;
use RuntimeException;

/** The shared status stream carries interface identity, link state and counters from one snapshot. */
final class InterfaceSample {
	public static function collect(DOMDocument $doc, ?InterfaceSnapshot $snapshot = null): array {
		return self::rows(NicStatusFactory::fromDocument($doc)->listing(snapshot: $snapshot));
	}

	public static function rows(array $listing): array {
		if (count($listing) > 128) {
			throw new RuntimeException('Too many interfaces for a live sample.');
		}
		$data = [];
		foreach ($listing as $row) {
			$data[] = ['name' => $row['name'], 'description' => substr($row['description'], 0, 160),
				'device' => $row['device'], 'enabled' => $row['enabled'],
				'link' => ['state' => $row['link']['state']], 'counters' => $row['counters']];
		}
		return $data;
	}
}
