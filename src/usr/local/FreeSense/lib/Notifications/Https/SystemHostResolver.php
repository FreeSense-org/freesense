<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Https;

/** Resolves names through the system resolver (A and AAAA records), at most eight addresses. */
final readonly class SystemHostResolver implements HostResolver {
	public function resolve(string $host): array {
		$addresses = [];
		$records = @dns_get_record($host . '.', DNS_A | DNS_AAAA);
		foreach (is_array($records) ? $records : [] as $record) {
			$address = $record['ip'] ?? $record['ipv6'] ?? null;
			if (is_string($address) && filter_var($address, FILTER_VALIDATE_IP) !== false) {
				$addresses[] = $address;
			}
		}
		if ($addresses === []) {
			foreach (@gethostbynamel($host) ?: [] as $address) {
				$addresses[] = $address;
			}
		}
		return array_slice(array_values(array_unique($addresses)), 0, 8);
	}
}
