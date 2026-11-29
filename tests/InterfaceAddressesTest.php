<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Network\Interfaces\InterfaceAddresses;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

putenv('FREESENSE_DHCLIENT_DIR=' . sys_get_temp_dir() . '/freesense-dhclient-' . bin2hex(random_bytes(6)));

function ifCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

$doc = new DOMDocument();
$doc->loadXML('<freesense><interfaces>'
	. '<wan><enable/><if>vtnet0</if><ipaddr>dhcp</ipaddr></wan>'
	. '<lan><enable/><if>vtnet1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<opt1><enable/><if>vtnet2</if><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet></opt1>'
	. '<opt2><enable/><if>vtnet3</if><ipaddr>dhcp</ipaddr></opt2>'
	. '<opt3><if>vtnet4</if><ipaddr>203.0.113.1</ipaddr><subnet>24</subnet></opt3>'
	. '<opt4><enable/><if>vtnet5</if></opt4>'
	. '<opt5><enable/><if>vtnet9</if><ipaddr>203.0.113.2</ipaddr><subnet>24</subnet></opt5>'
	. '<opt6><enable/><if>pppoe0</if><ipaddr>pppoe</ipaddr></opt6>'
	. '</interfaces></freesense>');
$link = static fn(string $name): string => "$name: flags=8802<BROADCAST,SIMPLEX,MULTICAST> metric 0 mtu 1500\n";
$collector = IfconfigFixture::collector(implode('', array_map($link, ['vtnet0', 'vtnet1', 'vtnet2', 'vtnet3', 'vtnet4', 'vtnet5'])));
$ran = [];
$running = [];
$command = static function (array $argv) use (&$ran, &$running): CommandOutput {
	if ($argv[0] === '/usr/sbin/service') {
		return new CommandOutput(in_array($argv[3], $running, true) ? 0 : 1, '');
	}
	$ran[] = implode(' ', $argv);
	return new CommandOutput(0, '');
};
$addresses = new InterfaceAddresses($collector, $command);

// Boot: every enabled optional interface gets its saved IPv4 setting; WAN, LAN, disabled and PPP ones are left alone.
$lines = $addresses->applyOptional($doc);
ifCheck(in_array('/sbin/ifconfig vtnet2 inet 198.51.100.2/24 up', $ran, true), 'The static OPT address is applied: ' . implode('; ', $ran));
// Beside a DHCP WAN the optional client runs the script that never takes the default route.
ifCheck(count(preg_grep('~^/sbin/dhclient -b -c \S+dhclient_opt2\.conf vtnet3$~', $ran)) === 1, 'The OPT DHCP client starts: ' . implode('; ', $ran));
ifCheck(file_get_contents(getenv('FREESENSE_DHCLIENT_DIR') . '/dhclient_opt2.conf') === 'script "/usr/local/libexec/freesense-dhclient-script";' . "\n",
	'The secondary client names the wrapper script.');
ifCheck(in_array('/sbin/ifconfig vtnet5 up', $ran, true), 'An interface without a type is brought up.');
ifCheck(array_filter($ran, static fn(string $c): bool => preg_match('/vtnet[0149]|pppoe/', $c) === 1) === [], 'Nothing else is touched: ' . implode('; ', $ran));
ifCheck(str_contains(implode("\n", $lines), 'OPT5 (vtnet9): the device is not present yet.'), 'A missing device is reported.');

// A link that comes up later: only a DHCP interface without a running client needs work.
$ran = [];
ifCheck($addresses->linkUp($doc, 'vtnet0') === 'wan' && in_array('/sbin/dhclient -b vtnet0', $ran, true), 'The WAN client starts when its link comes up.');
$ran = [];
$running = ['vtnet0'];
ifCheck($addresses->linkUp($doc, 'vtnet0') === null && $addresses->linkUp($doc, 'vtnet1') === null
	&& $addresses->linkUp($doc, 'vtnet4') === null && $ran === [], 'A running client, static and disabled interfaces are left alone.');

// A WAN without an IPv4 type is brought up too.
$ran = [];
$v6only = new DOMDocument();
$v6only->loadXML('<freesense><interfaces><wan><enable/><if>vtnet0</if><ipaddrv6>dhcp6</ipaddrv6></wan></interfaces></freesense>');
$addresses->applyOptional($v6only);
ifCheck($ran === ['/sbin/ifconfig vtnet0 up'], 'A WAN without IPv4 is brought up: ' . implode('; ', $ran));

// The devd rule hands link events to the configuration owner without blocking devd.
$rule = (string)file_get_contents(dirname(__DIR__) . '/src/usr/local/etc/devd/freesense-linkup.conf');
ifCheck(str_contains($rule, '"/usr/sbin/daemon -f /usr/local/sbin/freesense-config linkup $subsystem"') && str_contains($rule, 'LINK_UP'), 'The devd rule.');
echo "Optional interface addresses and link-up DHCP clients passed.\n";

// Interface Apply Changes: saved settings take effect now, disabled interfaces lose their addresses, the LAN waits for a reboot.
$ran = [];
$running = ['vtnet3'];
$live = "vtnet2: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
	inet 198.51.100.9 netmask 0xffffff00 broadcast 198.51.100.255
"
	. "vtnet4: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
	inet 203.0.113.1 netmask 0xffffff00 broadcast 203.0.113.255
"
	. $link('vtnet1') . $link('vtnet3');
$apply = new DOMDocument();
$apply->loadXML('<freesense><interfaces><lan><enable/><if>vtnet1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<opt1><enable/><if>vtnet2</if><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet></opt1><opt2><enable/><if>vtnet3</if><ipaddr>dhcp</ipaddr></opt2>'
	. '<opt3><if>vtnet4</if><ipaddr>203.0.113.1</ipaddr><subnet>24</subnet></opt3></interfaces></freesense>');
$notes = (new InterfaceAddresses(IfconfigFixture::collector($live), $command))->reconfigure($apply);
ifCheck(in_array('/sbin/ifconfig vtnet2 inet 198.51.100.9 -alias', $ran, true) && in_array('/sbin/ifconfig vtnet2 inet 198.51.100.2/24 up', $ran, true)
	&& in_array('/sbin/ifconfig vtnet4 inet 203.0.113.1 -alias', $ran, true) && array_filter($ran, static fn(string $c): bool => preg_match('/vtnet[13]/', $c) === 1) === [],
	'Apply replaces changed addresses and removes disabled ones: ' . implode('; ', $ran));
ifCheck(in_array('OPT1 reconfigured.', $notes, true) && in_array('OPT3 disabled.', $notes, true) && in_array('The changed LAN address takes effect after a reboot.', $notes, true),
	'Apply notes: ' . implode(' ', $notes));

// IPv6 routing starts at boot for a configured IPv6 interface type only.
$v6 = static function (string $wan): DOMDocument {
	$doc = new DOMDocument();
	$doc->loadXML('<freesense><interfaces><wan><enable/><if>vtnet0</if>' . $wan . '</wan></interfaces></freesense>');
	return $doc;
};
ifCheck(\FreeSense\Network\Routing\Ipv6Router::wanted($v6('<ipaddrv6>dhcp6</ipaddrv6>')) && !\FreeSense\Network\Routing\Ipv6Router::wanted($v6(''))
	&& !\FreeSense\Network\Routing\Ipv6Router::wanted($v6('<ipaddrv6>none</ipaddrv6>')), 'Boot IPv6 routing follows the configured types.');
echo "IPv6 boot selection passed.\n";
