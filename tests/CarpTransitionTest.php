<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* CARP state change: PPP links on the CARP address follow the role, the notice is raised once, other addresses are ignored. */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Ppp\PppLink;
use FreeSense\Network\Ppp\PppLinks;
use FreeSense\Network\VirtualIp\CarpTransition;
use FreeSense\Notifications\Severity;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function carpTransitionCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

$id = 'abcdef0123456';
$xml = '<freesense format="2.0"><interfaces>'
	. '<wan><enable/><if>pppoe0</if><ipaddr>pppoe</ipaddr></wan>'
	. '<lan><enable/><if>em0</if><ipaddr>192.0.2.2</ipaddr><subnet>24</subnet></lan></interfaces>'
	. "<virtualip><vip><uniqid>$id</uniqid><mode>carp</mode><interface>lan</interface><subnet>192.0.2.1</subnet><subnet_bits>24</subnet_bits>"
	. '<vhid>7</vhid><advbase>1</advbase><advskew>0</advskew><password>x</password></vip></virtualip>'
	. "<ppps><ppp><ptpid>0</ptpid><type>pppoe</type><if>pppoe0</if><ports>_vip$id</ports><username>u</username><password>" . base64_encode('p') . '</password></ppp></ppps></freesense>';
$dir = rtrim(sys_get_temp_dir(), '/') . '/fs-carp-transition-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save($xml);
	$doc = $store->document();

	carpTransitionCheck(PppLink::carpPort($doc, "_vip$id") === ['device' => 'em0', 'vhid' => 7], 'A _vip port resolves to the device and VHID.');
	carpTransitionCheck(PppLink::carpPort($doc, 'em0') === null && PppLink::carpPort($doc, '_vip0000000000000') === null, 'Other ports are not CARP ports.');
	carpTransitionCheck(PppLink::rolesOnCarp($doc, 'em0', 7) === ['wan'] && PppLink::rolesOnCarp($doc, 'em0', 8) === [], 'Only the link on this VHID is found.');
	$config = (new PppLink())->config($doc, 'wan', ['em0' => ['mtu' => 1500, 'inet' => []]]);
	carpTransitionCheck($config->ports() === ['em0'], 'mpd5 runs on the device that carries the CARP address.');

	$notices = $actions = [];
	$transition = new CarpTransition($store, static function (Severity $severity, string $subject, string $body) use (&$notices): void {
		$notices[] = [$severity, $subject, $body];
	}, static function (DOMDocument $doc, string $role, bool $up) use (&$actions): string {
		$actions[] = [$role, $up];
		return $role . ($up ? ' up' : ' down');
	});
	carpTransitionCheck($transition->handle(7, 'em0', 'MASTER') === ['wan up', 'notice'] && $actions === [['wan', true]], 'MASTER starts the link and tells the administrator.');
	carpTransitionCheck($notices[0][0] === Severity::Warning && str_contains($notices[0][2], '"7@em0"') && str_contains($notices[0][2], '192.0.2.1'), 'The notice names the VHID and address.');
	carpTransitionCheck($transition->handle(7, 'em0', 'BACKUP') === ['wan down', 'notice'] && $actions[1] === ['wan', false] && $notices[1][0] === Severity::Info, 'BACKUP stops the link.');
	carpTransitionCheck($transition->handle(7, 'em0', 'INIT') === [], 'INIT does nothing.');
	carpTransitionCheck($transition->handle(9, 'em0', 'MASTER') === [] && $transition->handle(7, 'em1', 'MASTER') === [] && count($notices) === 2, 'Unknown addresses are ignored.');

	// The PPP editor accepts an existing CARP address as a port and refuses a missing one.
	$save = static fn(string $port): array => PppLinks::save($store->document(), PppLinks::draft($store->document())['revision'] ?? '', '0',
		['type' => 'pppoe', 'links' => [['port' => $port]], 'username' => 'u']);
	$saved = $save("_vip$id");
	carpTransitionCheck(is_array($saved), 'An existing CARP address is accepted as a port.');
	try {
		$save('_vip0000000000000');
		throw new RuntimeException('A missing CARP address must be refused.');
	} catch (InvalidField $error) {
		carpTransitionCheck($error->field === 'links', 'The refusal names the links field.');
	}
} finally {
	array_map('unlink', glob($dir . '/*') ?: []);
	rmdir($dir);
}
echo "ok\n";
