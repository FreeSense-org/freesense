<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* GIF, GRE and VXLAN: pinned validation, rendered commands, the VXLAN pass rule, removal safety and the 1.2 import. */
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Automatic\DefaultRuleLogging;
use FreeSense\Firewall\Automatic\HostDefaults;
use FreeSense\Http\FormError;
use FreeSense\Http\Interfaces\GifForm;
use FreeSense\Http\Interfaces\GreForm;
use FreeSense\Http\Interfaces\VxlanForm;
use FreeSense\Network\Devices\DeviceCatalog;
use FreeSense\Network\Interfaces\InterfaceAssignments;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

function checkTunnel(bool $condition, string $message): void {
	if (!$condition) throw new RuntimeException($message);
}
function refuseTunnel(callable $operation, string $field, string $text): void {
	try {
		$operation();
	} catch (FormError $error) {
		checkTunnel(isset($error->fields[$field]) && str_contains($error->fields[$field], $text), "Wrong refusal $field: " . $error->getMessage() . json_encode($error->fields));
		return;
	}
	throw new RuntimeException("Expected a refusal of $field.");
}

$dir = realpath(sys_get_temp_dir()) . '/freesense-tunnel-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces><wan><if>em0</if><enable/><ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4></wan>'
		. '<lan><if>em1</if><enable/><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>'
		. '<virtualip><vip><mode>ipalias</mode><interface>lan</interface><uniqid>5f0000000000a</uniqid><subnet>192.0.2.7</subnet></vip></virtualip></freesense>');
	$observedText = "em0: flags=8843<UP> metric 0 mtu 1500\n\tether 52:54:00:00:00:01\n\tinet 198.51.100.9/24\nem1: flags=8843<UP> metric 0 mtu 9000\n\tether 52:54:00:00:00:02\n";
	$collector = IfconfigFixture::collector($observedText);
	$observed = $collector->collect()->devices;
	$allow = static function (): void {};
	$revision = static fn(): string => DeviceCatalog::revision($store->document());
	$render = static fn(array $list): array => array_map(static fn(array $argv): string => basename($argv[0]) . ' ' . implode(' ', array_slice($argv, 1)), $list);

	// GIF over a DHCP WAN: the observed address is the local endpoint.
	$gif = ['if' => 'wan', 'remote-addr' => '203.0.113.10', 'tunnel-local-addr' => '10.9.0.1', 'tunnel-remote-addr' => '10.9.0.2', 'tunnel-remote-net' => '30',
		'link1' => true, 'link2' => false, 'descr' => ''];
	$save = static fn($form, array $values) => $form->execute($store, ['revision' => $revision()] + $values, $allow, $collector);
	refuseTunnel(fn() => $save(GifForm::Create, ['tunnel-remote-addr' => '10.9.0.2/30'] + $gif), 'tunnel-remote-addr', 'valid IP');
	refuseTunnel(fn() => $save(GifForm::Create, ['tunnel-remote-net' => '33'] + $gif), 'tunnel-remote-net', 'between 1 and 32');
	$save(GifForm::Create, $gif);
	$unit = DeviceCatalog::units($store->document(), $observed)['gif0'];
	checkTunnel($render($unit->commands) === ['ifconfig gif0 create', 'ifconfig gif0 tunnel 198.51.100.9 203.0.113.10',
		'ifconfig gif0 inet 10.9.0.1 10.9.0.2 netmask 255.255.255.252', 'ifconfig gif0 link1', 'ifconfig gif0 up'] && $unit->needs === ['em0'],
		implode('; ', $render($unit->commands)));
	// Without an address yet the tunnel waits.
	checkTunnel(DeviceCatalog::units($store->document(), ['em0' => []])['gif0']->commands === null, 'A tunnel without a local address was rendered.');

	// GRE from a virtual IP, both families inside.
	$gre = ['if' => '_vip5f0000000000a', 'remote-addr' => '192.0.2.200', 'tunnel-local-addr' => '10.8.0.1', 'tunnel-remote-addr' => '10.8.0.2', 'tunnel-remote-net' => '30',
		'tunnel-local-addr6' => 'fd00:8::1', 'tunnel-remote-addr6' => 'fd00:8::2', 'tunnel-remote-net6' => '64', 'link1' => true, 'descr' => 'Branch'];
	refuseTunnel(fn() => $save(GreForm::Create, array_fill_keys(['tunnel-local-addr', 'tunnel-remote-addr', 'tunnel-local-addr6', 'tunnel-remote-addr6'], '') + $gre),
		'tunnel-local-addr', 'either a valid IPv4 or IPv6');
	$save(GreForm::Create, $gre);
	$unit = DeviceCatalog::units($store->document(), $observed)['gre0'];
	checkTunnel($render($unit->commands) === ['ifconfig gre0 create', 'ifconfig gre0 tunnel 192.0.2.7 192.0.2.200',
		'ifconfig gre0 inet 10.8.0.1 10.8.0.2 netmask 255.255.255.252', 'ifconfig gre0 inet6 fd00:8::1 fd00:8::2 prefixlen 128', 'ifconfig gre0 up']
		&& $render($unit->extra) === ['route -q -n add -inet 10.8.0.2/30 10.8.0.1', 'route -q -n add -inet6 fd00:8::2/64 fd00:8::1'],
		implode('; ', $render([...$unit->commands, ...$unit->extra])));

	// VXLAN: pinned checks, the MAC kept across edits, MTU from the parent and the firewall rule.
	$vxlan = ['if' => 'lan', 'ipproto' => 'inet', 'mode' => 'unicast', 'vni' => '42', 'remote-addr' => '192.0.2.50', 'mcastgroup' => '', 'localport' => '8472',
		'remoteport' => '', 'ttl' => '', 'learn' => false, 'allowrule' => true, 'descr' => ''];
	refuseTunnel(fn() => $save(VxlanForm::Create, ['remote-addr' => '224.1.1.1'] + $vxlan), 'remote-addr', 'multicast');
	refuseTunnel(fn() => $save(VxlanForm::Create, ['mode' => 'multicast', 'mcastgroup' => '224.0.0.5'] + $vxlan), 'mcastgroup', '224.0.1.0');
	refuseTunnel(fn() => $save(VxlanForm::Create, ['vni' => '16777216'] + $vxlan), 'vni', '16777215');
	// The permit needs a firewall apply, and the receipt says so; a change without it does not.
	checkTunnel(($save(VxlanForm::Create, $vxlan)['firewall'] ?? false) === true, 'No firewall notice for the new VXLAN permit.');
	preg_match('~<mac>([0-9a-f:]{17})</mac>~', $store->read(), $mac);
	checkTunnel(str_contains($store->read(), '<vxlanif>vxlan0</vxlanif>') && str_contains($store->read(), '<nolearn></nolearn><allowrule></allowrule>') && $mac !== [], $store->read());
	refuseTunnel(fn() => $save(VxlanForm::Create, $vxlan), 'vni', 'already uses VNI 42');
	$unit = DeviceCatalog::units($store->document(), $observed)['vxlan0'];
	checkTunnel($render($unit->commands) === ['ifconfig vxlan0 create', "ifconfig vxlan0 ether {$mac[1]} vxlanid 42 vxlanlocal 192.0.2.1 vxlanremote 192.0.2.50 vxlanlocalport 8472 -vxlanlearn",
		'ifconfig vxlan0 mtu 8950', 'ifconfig vxlan0 up'], implode('; ', $render($unit->commands)));
	checkTunnel(!isset($save(VxlanForm::Edit, ['id' => '0', 'vni' => '43'] + $vxlan)['firewall']), 'A notice without a changed permit.');
	checkTunnel(str_contains($store->read(), "<mac>{$mac[1]}</mac>"), 'The MAC address changed.');
	$rules = HostDefaults::fromDocument($store->document())->blocks(DefaultRuleLogging::fromDocument($store->document()));
	checkTunnel(str_contains($rules, 'on em1 inet proto udp from 192.0.2.50 to (em1) port = 8472'), $rules);

	// Tunnels are assignable and in use while assigned; their parent interface is in use.
	$assignments = new InterfaceAssignments();
	$store->editDocument(static fn(DOMDocument $doc) => $assignments->add($doc, 'gre0', $observed, false));
	refuseTunnel(fn() => GreForm::Remove->execute($store, ['revision' => $revision(), 'id' => '0'], $allow, $collector), 'id', 'interface OPT1');
	$areas = array_column($assignments->usageOf($store->document(), 'lan'), 'area');
	checkTunnel(in_array('VXLAN tunnels', $areas, true), 'The tunnel parent is not in use: ' . json_encode($areas));

	$legacy = '<?xml version="1.0"?><freesense><version>24.0</version><system/><interfaces><wan><if>em0</if><enable/><ipaddr>198.51.100.9</ipaddr><subnet>24</subnet></wan>'
		. '<lan><if>em1</if><enable/><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan><opt1><if>gif0</if><enable/><descr>Six</descr></opt1></interfaces>'
		. '<virtualip><vip><mode>ipalias</mode><interface>wan</interface><uniqid>5f0000000000b</uniqid><subnet>198.51.100.20</subnet><subnet_bits>24</subnet_bits></vip></virtualip>'
		. '<gifs><gif><if>wan</if><tunnel-local-addr>10.9.0.1</tunnel-local-addr><tunnel-remote-addr>10.9.0.2</tunnel-remote-addr><tunnel-remote-net>30</tunnel-remote-net>'
		. '<remote-addr>203.0.113.10</remote-addr><descr></descr><gifif>gif0</gifif></gif></gifs>'
		. '<gres><gre><if>_vip5f0000000000b</if><tunnel-local-addr>10.8.0.1</tunnel-local-addr><tunnel-remote-addr>10.8.0.2</tunnel-remote-addr><tunnel-remote-net>30</tunnel-remote-net>'
		. '<tunnel-local-addr6></tunnel-local-addr6><tunnel-remote-addr6></tunnel-remote-addr6><tunnel-remote-net6></tunnel-remote-net6><remote-addr>203.0.113.11</remote-addr><greif>gre0</greif></gre></gres>'
		. '<vxlans><vxlan><if>lan</if><ipproto>inet</ipproto><mode>multicast</mode><vni>7</vni><mcastgroup>239.1.1.1</mcastgroup><mac>02:11:22:33:44:55</mac><vxlanif>vxlan3</vxlanif></vxlan></vxlans></freesense>';
	$result = ConfigurationImporter12::analyse($legacy);
	foreach (['<gifif>gif0</gifif>', '<greif>gre0</greif>', '<if>_vip5f0000000000b</if>', '<vxlanif>vxlan3</vxlanif>', '<mac>02:11:22:33:44:55</mac>'] as $expected) {
		checkTunnel(str_contains($result['xml'], $expected), "Missing $expected: " . implode("\n", $result['report']['unsupported']));
	}
	checkTunnel(preg_match('/GIF|GRE|VXLAN|Six/', implode("\n", $result['report']['unsupported'])) !== 1, implode("\n", $result['report']['unsupported']));
	echo "Tunnel tests passed.\n";
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $item) {
		$item->isDir() ? rmdir($item->getPathname()) : unlink($item->getPathname());
	}
	rmdir($dir);
}
