<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Network\LocalAddresses;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$expected = [];
foreach (net_get_interfaces() as $interface) {
	foreach (array_column($interface['unicast'] ?? [], 'address') as $address) {
		if (filter_var($address, FILTER_VALIDATE_IP) !== false) {
			$expected[] = bin2hex(inet_pton($address));
		}
	}
}
$actual = array_map(static fn(string $address): string => bin2hex(inet_pton($address)), LocalAddresses::observed());
if ($expected === [] || $actual !== array_values(array_unique($expected))) {
	throw new RuntimeException('The shared listener and DNS address inventory differs from the local network stack.');
}
echo "Local IPv4 and IPv6 address observation agrees with the available native interfaces.\n";
