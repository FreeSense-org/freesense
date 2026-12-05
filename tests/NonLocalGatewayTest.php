<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Network\Routing\IpDefaultRoute;
use FreeSense\Network\Routing\StaticRouteReceipt;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/FakeNetworkFacts.php';

function nl(bool $ok, string $reason): void { if (!$ok) throw new RuntimeException($reason); }

// A hosting WAN: a /32 address and a next hop outside it ("Use non-local gateway").
$doc = ConfigurationDocument::parse('<freesense format="2.0"><interfaces>'
	. '<lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<wan><enable/><if>em1</if><ipaddr>198.51.100.77</ipaddr><subnet>32</subnet><upstream4>198.51.100.1</upstream4></wan>'
	. '<opt1><enable/><if>em2</if><ipaddr>203.0.113.17</ipaddr><subnet>28</subnet></opt1>'
	. '<opt2><enable/><if>em3</if><ipaddr>203.0.113.200</ipaddr><subnet>32</subnet></opt2>'
	. '</interfaces><system><hostname>fixture</hostname></system></freesense>');
$rev = static fn(): string => StaticRouting::draft($doc)['revision'];
$gateway = ['name' => 'Cloud_GW', 'role' => 'opt1', 'address' => '203.0.113.99', 'enabled' => true];
try {
	StaticRouting::saveGateway($doc, $rev(), null, $gateway);
	throw new RuntimeException('An off-subnet next hop needs the option.');
} catch (InvalidField $error) {
	nl($error->field === 'address', 'Refused on ' . $error->field);
}
$saved = StaticRouting::saveGateway($doc, $rev(), null, $gateway + ['nonlocal' => true]);
$row = StaticRouting::definitions($doc)['gateways'][0];
nl(($row['nonlocal'] ?? false) === true && str_contains((string)$doc->saveXML(), '<nonlocal>1</nonlocal>'), 'The flag is stored.');
$link = StaticRouting::gatewayBindings($doc, StaticRouting::definitions($doc))[$saved['id']];
nl(array_keys($link) === ['gateway', 'role', 'device', 'primary', 'prefix', 'nonlocal'] && $link['prefix'] === 28 && $link['device'] === 'em2', 'The binding carries the flag: ' . json_encode($link));
StaticRouteReceipt::requireLink($link);
// The receipt refuses the same off-subnet binding without the flag, and a flag that is not exactly true.
foreach ([array_diff_key($link, ['nonlocal' => true]), [...$link, 'nonlocal' => false], [...$link, 'nonlocal' => 1]] as $bad) {
	try {
		StaticRouteReceipt::requireLink($bad);
		throw new RuntimeException('A tampered binding must be refused.');
	} catch (RuntimeException $error) {
		nl(str_contains($error->getMessage(), 'binding') || str_contains($error->getMessage(), 'outside'), $error->getMessage());
	}
}
// Switching it off again removes the element and the next hop is refused.
try {
	StaticRouting::saveGateway($doc, $rev(), $saved['id'], $gateway + ['nonlocal' => false]);
	throw new RuntimeException('Without the option the next hop is off-subnet.');
} catch (InvalidField) {
}
nl(StaticRouting::definitions($doc)['gateways'][0]['nonlocal'] === true, 'A refused save keeps the saved row.');

// A /32 interface has no other host: its next hop is non-local without asking, and the WAN gateway check allows it.
$cloud = StaticRouting::saveGateway($doc, $rev(), null, ['name' => 'Host_GW', 'role' => 'opt2', 'address' => '203.0.113.150', 'enabled' => true]);
$hosted = StaticRouting::gatewayBindings($doc, StaticRouting::definitions($doc))[$cloud['id']];
nl(($hosted['nonlocal'] ?? false) === true && $hosted['prefix'] === 32, 'A /32 next hop is non-local.');
StaticRouteReceipt::requireLink($hosted);
\FreeSense\Network\Interfaces\WanAddress::checkGateway('198.51.100.77', '32', '198.51.100.1');
try {
	\FreeSense\Network\Interfaces\WanAddress::checkGateway('198.51.100.77', '24', '203.0.113.1');
	throw new RuntimeException('An off-subnet gateway needs a /32 WAN.');
} catch (InvalidArgumentException) {
}

// The native owner adds the direct host route once, then finds it.
$facts = new FakeNetworkFacts();
$rows = [['destination' => '203.0.113.16', 'prefix' => 28, 'gateway' => 'link#3', 'flags' => ['U'], 'interface' => 'em2']];
$facts->routeResolver = static function (string $family) use (&$rows): array { return $family === 'inet' ? $rows : []; };
$calls = [];
$command = static function (array $argv) use (&$calls, &$rows): CommandOutput {
	$calls[] = implode(' ', $argv);
	$rows[] = ['destination' => '203.0.113.99', 'prefix' => 32, 'gateway' => 'link#3', 'flags' => ['U', 'H', 'S'], 'interface' => 'em2'];
	return new CommandOutput(0, '');
};
$table = new IpDefaultRoute($command, 4, $facts);
$table->addHostRoute('203.0.113.99', 'em2', 0);
nl($calls === ['/sbin/route -n add -inet -host 203.0.113.99 -iface em2 -fib 0'], 'Host route command: ' . implode('|', $calls));
$table->addHostRoute('203.0.113.99', 'em2', 0);
nl(count($calls) === 1, 'The route is added only once.');
