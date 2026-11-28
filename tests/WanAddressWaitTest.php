<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Network\Interfaces\WanAddressWait;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function waitCheck(bool $condition, string $message): void {
	if (!$condition) {
		throw new RuntimeException($message);
	}
}
function waitDoc(string $wan): DOMDocument {
	return ConfigurationDocument::parse('<freesense format="2.0"><interfaces><lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
		. $wan . '</interfaces></freesense>');
}
$dhcp = waitDoc('<wan><enable/><if>em0</if><ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4></wan>');
$static = waitDoc('<wan><enable/><if>em0</if><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet><upstream4>198.51.100.1</upstream4></wan>');

// The lease arrives on the third poll: the wait polls the WAN device and returns.
$polls = 0;
$slept = 0;
$wait = new WanAddressWait(function (string $device) use (&$polls): bool {
	waitCheck($device === 'em0', 'The WAN device is polled.');
	return ++$polls >= 3;
}, function (int $seconds) use (&$slept): void { $slept += $seconds; }, 10);
waitCheck($wait->await($dhcp) && $polls === 3 && $slept === 2, 'A late lease is awaited.');

// No lease: the wait is bounded and reports it.
$slept = 0;
$never = new WanAddressWait(static fn(): bool => false, function (int $seconds) use (&$slept): void { $slept += $seconds; }, 5);
waitCheck(!$never->await($dhcp) && $slept === 5, 'The wait is bounded.');

// A static WAN, no WAN, or an address already present never sleeps.
$never = new WanAddressWait(static fn(): bool => throw new LogicException('Not polled.'), static fn(int $s) => throw new LogicException('Not slept.'), 5);
waitCheck($never->await($static) && $never->await(waitDoc('')), 'Static and absent WANs need no wait.');
$now = new WanAddressWait(static fn(): bool => true, static fn(int $s) => throw new LogicException('Not slept.'), 5);
waitCheck($now->await($dhcp), 'An addressed WAN returns at once.');
echo "ok\n";
