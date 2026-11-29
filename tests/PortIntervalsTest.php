<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Firewall\Aliases\PortIntervals;
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$lookup = static fn($name, $proto) => ['tcp' => ['web' => 80, 'dual' => 443], 'udp' => ['dual' => 53]][$proto][$name] ?? false;
$members = ['443', '86:90', 'web:82', '82:85', '65535', '1', 'dual'];
if (PortIntervals::resolve($members, 'tcp', $lookup)->bounds !== [[1,1], [80,90], [443,443], [65535,65535]]
	|| PortIntervals::resolve(['dual', '53:55'], 'udp', $lookup)->bounds !== [[53,55]]) {
	throw new RuntimeException('Port interval union broadened a gap or resolved the wrong service.');
}
foreach ([[], ['0'], ['65536'], ['1:0'], ['5:3'], ['8:80:81'], ['web'], ['x y'], [1], array_fill(0, 20001, '3')] as $bad) {
	try {
		PortIntervals::resolve($bad, 'udp', $lookup);
		throw new RuntimeException('Malformed or unavailable port admitted.');
	} catch (InvalidArgumentException) {}
}
echo "Ordered interval union, protocol-specific named ports, bounds and malformed input passed.\n";
