<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* DHCP on any interface (as 1.2): beside a DHCP or static WAN, with one owner of the default route. */

use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\DefaultPolicy;
use FreeSense\Network\Gateways\DefaultGatewaySelection;
use FreeSense\Network\Interfaces\DhcpDefaultRoute;
use FreeSense\Network\Interfaces\Dhcp4ClientConfig;
use FreeSense\Network\Interfaces\WanAddress;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
require __DIR__ . '/fixtures/TestPacketFilter.php';

const WAN_DHCP = '<wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4></wan>';
const WAN_STATIC = '<wan><enable/><if>em1</if><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet><upstream4>198.51.100.1</upstream4></wan>';
const LAN_DHCP = '<lan><enable/><if>em0</if><ipaddr>dhcp</ipaddr></lan>';
const LAN = '<lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>';
const OPT_DHCP = '<opt1><enable/><if>em2</if><ipaddr>dhcp</ipaddr></opt1>';

function check(bool $ok, string $reason): void {
	if (!$ok) {
		throw new RuntimeException($reason);
	}
}

function doc(string $interfaces, string $rest = ''): DOMDocument {
	return ConfigurationDocument::parse('<freesense format="2.0"><interfaces>' . $interfaces . '</interfaces>' . $rest . '</freesense>');
}

function owners(DOMDocument $doc, array $roles): array {
	return array_values(array_filter($roles, static fn(string $role): bool => DhcpDefaultRoute::owns($doc, $role)));
}

// A DHCP or static WAN owns the default route; every other DHCP client takes its address only.
foreach ([WAN_DHCP, WAN_STATIC] as $wan) {
	$doc = doc(LAN_DHCP . $wan . OPT_DHCP);
	check(WanAddress::validatedSettings($doc) !== null, 'DHCP beside the WAN was refused.');
	check(owners($doc, ['wan', 'lan', 'opt1']) === ['wan'], 'The WAN does not own the default route.');
	$secondary = (string)Dhcp4ClientConfig::render($doc, 'opt1', 'em2');
	check($secondary === 'script "' . DhcpDefaultRoute::SECONDARY_SCRIPT . "\";\n", $secondary);
}
$wanSettings = doc(WAN_DHCP . OPT_DHCP);
check(Dhcp4ClientConfig::render($wanSettings, 'wan', 'em1') === null, 'The WAN client runs the stock script.');
$named = doc(WAN_STATIC . '<opt1><enable/><if>em2</if><ipaddr>dhcp</ipaddr><dhcphostname>edge</dhcphostname></opt1>');
check(str_starts_with((string)Dhcp4ClientConfig::render($named, 'opt1', 'em2'), 'script "') && str_contains((string)Dhcp4ClientConfig::render($named, 'opt1', 'em2'),
	'send host-name "edge";'), 'Client settings of a secondary interface are kept.');

// Without a WAN gateway the first DHCP interface owns it, unless a default gateway is selected.
$lanOnly = doc(LAN_DHCP . OPT_DHCP);
check(owners($lanOnly, ['lan', 'opt1']) === ['lan'], 'LAN-only DHCP does not own the route.');
$selected = doc(LAN_DHCP, '<gateways><defaultgw4>GW</defaultgw4></gateways>');
check(owners($selected, ['lan']) === [], 'A selected default gateway must own the route.');
$dual = doc(LAN . WAN_DHCP . OPT_DHCP, '<gateways><defaultgw4>Failover</defaultgw4></gateways>');
check(owners($dual, ['wan', 'opt1']) === [], 'A selected group must own the route of both DHCP WANs.');
check(str_starts_with((string)Dhcp4ClientConfig::render($dual, 'wan', 'em1'), 'script "'), 'The DHCP WAN client of a dual WAN takes its address only.');

// The cloud shape (DHCP WAN and DHCP LAN) and a second DHCP uplink compile, confirm and translate.
foreach ([LAN_DHCP . WAN_DHCP, LAN . WAN_DHCP . OPT_DHCP] as $interfaces) {
	$dir = sys_get_temp_dir() . '/freesense-dhcp-any-' . bin2hex(random_bytes(8));
	mkdir($dir, 0700);
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces>' . $interfaces . '</interfaces></freesense>');
	$kernel = new TestPacketFilter();
	$default = new DefaultPolicy($store, new PolicyActivation($store, new ActivationJournal($dir), $kernel));
	$result = $default->ensure();
	check($result['state'] === 'confirmed' && $kernel->native['enabled'], $result['message']);
	$text = SavedCandidate::fromDocument($store->document())->text;
	check(str_contains($text, 'pass in quick on em0 inet from any to any') && str_contains($text, 'nat on em1'), $text);
	if (str_contains($interfaces, 'opt1')) {
		check(str_contains($text, 'nat on em2 inet from 192.0.2.0/24'), 'The second uplink does not translate the LAN: ' . $text);
	}
	foreach (glob($dir . '/{,.}*', GLOB_BRACE) ?: [] as $entry) {
		if (is_file($entry)) {
			unlink($entry);
		}
	}
	@rmdir($dir);
}

echo "DHCP on any interface: default route ownership, client scripts, selection and compiled cloud and multi-uplink policies passed.\n";
