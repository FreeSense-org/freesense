<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network;

use RuntimeException;

/** Read local IP addresses in the management process's network stack. */
final class LocalAddresses {
	/** @return list<string> IPv4 and IPv6 literals in native presentation form. */
	public static function observed(): array {
		$interfaces = net_get_interfaces();
		if ($interfaces === false || $interfaces === []) {
			throw new RuntimeException('Could not verify the local interface addresses.');
		}
		$addresses = [];
		foreach ($interfaces as $interface) {
			foreach ($interface['unicast'] ?? [] as $entry) {
				$address = $entry['address'] ?? null;
				if (is_string($address) && filter_var($address, FILTER_VALIDATE_IP) !== false) {
					$addresses[inet_ntop(inet_pton($address))] = true;
				}
			}
		}
		return array_keys($addresses);
	}
}
