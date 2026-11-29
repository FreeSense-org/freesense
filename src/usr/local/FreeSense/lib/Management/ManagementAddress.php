<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Management;

use FreeSense\Network\Diagnostics\SnapshotCollector;
use Throwable;

/** The IPv4 address a DHCP management interface holds now. The listener and its certificate follow it. */
final class ManagementAddress {
	public static function observe(string $device): ?string {
		if (PHP_OS !== 'FreeBSD') {
			return null;
		}
		try {
			$addresses = (new SnapshotCollector())->collect($device)->devices[$device]['inet'] ?? [];
		} catch (Throwable) {
			return null;
		}
		foreach ($addresses as $entry) {
			$address = (string)($entry['address'] ?? '');
			if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false
				&& !str_starts_with($address, '127.') && !str_starts_with($address, '169.254.') && !str_starts_with($address, '0.')) {
				return $address;
			}
		}
		return null;
	}
}
