<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\Interfaces\InterfaceSettingsForm;
use FreeSense\Http\Interfaces\InterfaceSettingsPage;
use FreeSense\Network\Interfaces\InterfaceIpv6Settings;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

function d6p(bool $condition, string $message): void {
	if (!$condition) {
		throw new RuntimeException($message);
	}
}
function d6Refuse(callable $operation, int $code, ?string $field = null, ?string $text = null): void {
	try {
		$operation();
	} catch (FormError $error) {
		d6p($error->status === $code && ($field === null || isset($error->fields[$field]))
			&& ($text === null || str_contains($error->getMessage() . implode(' ', $error->fields), $text)),
			'Wrong diagnostic: ' . $error->status . ' ' . $error->getMessage() . ' ' . json_encode($error->fields));
		return;
	}
	throw new RuntimeException('Expected a refusal at line ' . debug_backtrace()[0]['line'] . '.');
}

// A pinned 1.2-style WAN with DHCPv6, a /56 delegation and advanced fields as 1.2 stores them ("Selected", empty switches).
$wan = '<wan><if>em1</if><enable/><ipaddr>dhcp</ipaddr><ipaddrv6>dhcp6</ipaddrv6><dhcp6-duid>keep-me</dhcp6-duid><dhcp6-ia-pd-len>8</dhcp6-ia-pd-len>'
	. '<dhcp6-ia-pd-send-hint></dhcp6-ia-pd-send-hint><dhcp6prefixonly></dhcp6prefixonly><dhcp6cvpt>vo</dhcp6cvpt>'
	. '<adv_dhcp6_id_assoc_statement_address_enable>Selected</adv_dhcp6_id_assoc_statement_address_enable>'
	. '<adv_dhcp6_key_info_statement_secret>c2VjcmV0</adv_dhcp6_key_info_statement_secret></wan>';
$lan =
	'<lan><if>em0</if><enable/><descr>Office</descr><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><ipaddrv6>track6</ipaddrv6><track6-interface>wan</track6-interface><track6-prefix-id>0</track6-prefix-id></lan>';
$dir = realpath(sys_get_temp_dir()) . '/freesense-d6page-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces>' . $lan . $wan
		. '<opt1><if>em2</if><enable/></opt1><opt2><if>em3</if><enable/><ipaddrv6>6rd</ipaddrv6><prefix-6rd>2001:db8::/32</prefix-6rd><gateway-6rd>192.0.2.254</gateway-6rd><prefix-6rd-v4plen>8</prefix-6rd-v4plen></opt2></interfaces><system><hostname>keep</hostname></system></freesense>');
	$collector = IfconfigFixture::collector(static fn(): string => implode("\n", [
		'em0: flags=8843<UP,BROADCAST,RUNNING> metric 0 mtu 1500', "\tether 52:54:00:00:00:01",
		'em1: flags=8843<UP,BROADCAST,RUNNING> metric 0 mtu 1500', "\tether 52:54:00:00:00:02",
		'em2: flags=8843<UP,BROADCAST,RUNNING> metric 0 mtu 1500', "\tether 52:54:00:00:00:03",
		'em3: flags=8843<UP,BROADCAST,RUNNING> metric 0 mtu 1500', "\tether 52:54:00:00:00:04",
	]));
	$page = new InterfaceSettingsPage($collector);
	$data = fn(string $role): array => $page->read($store, $store->document(), InterfaceSettingsForm::PATH, ['if' => $role])->packet()['body']['data'];
	$save = function (string $role, array $change) use ($data, $store, $collector): array {
		$state = $data($role);
		$values = ['revision' => $state['revision'], 'role' => $role, 'enable' => $state['enabled'], 'descr' => $state['description'] ?: $state['label'],
			'type' => $state['type'], 'cidr' => $state['cidr'], 'gateway' => $state['gateway'], 'blockpriv' => $state['blockpriv'],
			'blockbogons' => $state['blockbogons']] + $state['ipv6Settings'];
		return InterfaceSettingsForm::Save->execute($store, $change + $values, static fn() => null, $collector);
	};

	// 1. Read: the pinned values, the secret is write-only, the trackable list carries the prefix ID room.
	$w = $data('wan');
	$six = $w['ipv6Settings'];
	d6p($six['type6'] === 'dhcp6' && $six['dhcp6-ia-pd-len'] === '8' && $six['dhcp6-ia-pd-send-hint'] && $six['dhcp6prefixonly'] && !$six['dhcp6withoutra']
		&& $six['dhcp6cvpt'] === 'vo' && $six['adv_dhcp6_id_assoc_statement_address_enable'] === true, 'Wrong DHCPv6 read: ' . json_encode($six));
	d6p($six[InterfaceIpv6Settings::SECRET] === '' && $w['ipv6SecretStored'] && !str_contains(json_encode($w), 'c2VjcmV0'), 'The secret reached the browser.');
	d6p(isset($w['dhcp6Notes']['dhcp6withoutra']), 'The RA-wait note is shown.');
	$l = $data('lan');
	d6p($l['ipv6Settings']['type6'] === 'track6' && $l['ipv6Settings']['track6-interface'] === 'wan'
		&& $l['ipv6Trackable'] === [['role' => 'wan', 'label' => 'WAN', 'maxPrefixId' => 255],
		['role' => 'opt2', 'label' => 'OPT2', 'maxPrefixId' => 255]], 'Wrong track read.');
	$rd = $data('opt2')['ipv6Settings'];
	d6p($rd['type6'] === '6rd' && $rd['prefix-6rd'] === '2001:db8::/32' && $rd['gateway-6rd'] === '192.0.2.254' && $rd['prefix-6rd-v4plen'] === '8', '6rd read.');

	// 2. A re-save with nothing changed leaves the file byte for byte (after the first save, which adds the WAN description and
	// DHCP upstream marker of the IPv4 owner and the store's empty-element form).
	$save('wan', []);
	$before = $store->read();
	d6p(str_contains($before, '<dhcp6-ia-pd-send-hint/><dhcp6prefixonly/><dhcp6cvpt>vo</dhcp6cvpt>'), 'The first save kept the DHCPv6 elements.');
	$save('wan', []);
	$save('lan', []);
	d6p($store->read() === $before, "A plain re-save changed the file:\n" . $store->read());

	// 3. Change switches: only those elements change; the secret is kept when the field is empty; dhcp6-duid stays.
	$save('wan', ['dhcp6withoutra' => true, 'dhcp6prefixonly' => false, 'dhcp6-ia-pd-len' => '4']);
	$text = $store->read();
	d6p(str_contains($text, '<dhcp6withoutra/>') && !str_contains($text, 'dhcp6prefixonly') && str_contains($text, '<dhcp6-ia-pd-len>4</dhcp6-ia-pd-len>')
		&& str_contains($text, 'c2VjcmV0') && str_contains($text, '<dhcp6-duid>keep-me</dhcp6-duid>') && str_contains($text, '<dhcp6-ia-pd-send-hint/>'), "Wrong switch write:\n$text");
	$save('wan', [InterfaceIpv6Settings::SECRET => 'bmV3']);
	d6p(str_contains($store->read(), '<adv_dhcp6_key_info_statement_secret>bmV3</adv_dhcp6_key_info_statement_secret>'), 'A new secret is stored.');

	// 4. Refusals (pinned messages) leave the file untouched.
	$before = $store->read();
	d6Refuse(fn() => $save('wan', ['dhcp6-ia-pd-len' => 'none', 'dhcp6-ia-pd-send-hint' => true]), 422, 'dhcp6-ia-pd-send-hint', 'Send IPv6 prefix hint');
	d6Refuse(fn() => $save('wan', ['adv_dhcp6_id_assoc_statement_address_id' => 'x']), 422, 'adv_dhcp6_id_assoc_statement_address_id');
	d6Refuse(fn() => $save('wan', ['adv_dhcp6_id_assoc_statement_address' => 'nope']), 422, 'adv_dhcp6_id_assoc_statement_address');
	d6Refuse(fn() => $save('wan', ['adv_dhcp6_interface_statement_send_options' => "ia-na 0\nscript /x"]), 422, 'adv_dhcp6_interface_statement_send_options');
	d6Refuse(fn() => $save('wan', ['adv_dhcp6_config_file_override_path' => 'relative']), 422, 'adv_dhcp6_config_file_override_path');
	d6Refuse(fn() => $save('opt1', ['type6' => 'track6', 'track6-interface' => 'lan']), 422, 'track6-interface', 'valid interface to track');
	d6Refuse(fn() => $save('opt1', ['type6' => 'track6', 'track6-interface' => 'wan', 'track6-prefix-id--hex' => '10']), 422, 'track6-prefix-id--hex', 'out of range');
	d6Refuse(fn() => $save('opt1', ['type6' => 'track6', 'track6-interface' => 'wan', 'track6-prefix-id--hex' => 'zz']), 422, 'track6-prefix-id--hex', 'hexadecimal');
	d6Refuse(fn() => $save('opt1', ['type6' => 'track6', 'track6-interface' => 'wan', 'track6-prefix-id--hex' => '0']), 422, 'track6-prefix-id--hex', 'already being used in Office');
	d6Refuse(fn() => $save('opt1', ['type6' => 'keep']), 422, 'type6');
	d6Refuse(fn() => $save('opt1', ['type6' => '6rd', 'prefix-6rd' => '2001:db8::', 'gateway-6rd' => '192.0.2.1']), 422, 'prefix-6rd', 'valid IPv6 prefix');
	d6Refuse(fn() => $save('opt1', ['type6' => '6rd', 'prefix-6rd' => '2001:db9::/32', 'gateway-6rd' => 'x']), 422, 'gateway-6rd', 'IPv4 address');
	d6Refuse(fn() => $save('opt1', ['type6' => '6rd', 'prefix-6rd' => '2001:db8::/32', 'gateway-6rd' => '192.0.2.1']), 422, 'prefix-6rd', 'single 6rd prefix');
	d6Refuse(fn() => $save('opt1', ['type6' => '6rd', 'prefix-6rd' => '2001:db9::/48', 'gateway-6rd' => '192.0.2.1', 'prefix-6rd-v4plen' => '0']), 422, 'prefix-6rd-v4plen', 'exceed');
	d6p($store->read() === $before, 'A refused save changed the file.');

	// 5. OPT1 tracks WAN with prefix ID f; SLAAC on OPT1 then removes the tracking elements; None removes ipaddrv6.
	$save('opt1', ['type6' => 'track6', 'track6-interface' => 'wan', 'track6-prefix-id--hex' => 'F']);
	d6p(
		str_contains($store->read(),
		'<opt1><if>em2</if><enable/><descr>OPT1</descr><ipaddrv6>track6</ipaddrv6><track6-interface>wan</track6-interface><track6-prefix-id>15</track6-prefix-id></opt1>'),
		"Track write:\n" . $store->read());
	$save('opt1', ['type6' => 'slaac', 'slaacusev4iface' => true]);
	d6p(str_contains($store->read(), '<opt1><if>em2</if><enable/><descr>OPT1</descr><ipaddrv6>slaac</ipaddrv6><slaacusev4iface/></opt1>'), 'SLAAC write.');
	$save('opt1', ['type6' => '6to4']);
	d6p(str_contains($store->read(), '<opt1><if>em2</if><enable/><descr>OPT1</descr><ipaddrv6>6to4</ipaddrv6></opt1>'), '6to4 write.');
	d6Refuse(fn() => $save('opt2', ['type6' => '6to4']), 422, 'type6', 'Only one interface can be configured as 6to4');
	$save('opt1', ['type6' => 'none']);
	d6p(str_contains($store->read(), '<opt1><if>em2</if><enable/><descr>OPT1</descr></opt1>'), 'None write.');

	// 6. Static IPv6 routing owns LAN and WAN: switching another interface to DHCPv6 is refused with the page to use.
	$store->editDocument(static function (DOMDocument $doc): void { $doc->documentElement->appendChild($doc->createElement('routing6')); });
	d6Refuse(fn() => $save('opt1', ['type6' => 'dhcp6']), 422, 'type6', 'Static IPv6');
	d6p(array_key_exists('type6', InterfaceSettingsForm::ipv6Fields())
		&& InterfaceSettingsForm::Save->schema()['fields'][InterfaceIpv6Settings::SECRET]['sensitive'] === true, 'Schema carries the IPv6 fields.');
} finally {
	array_map('unlink', array_filter(glob($dir . '/{,.}*', GLOB_BRACE) ?: [], 'is_file'));
	foreach (glob($dir . '/*', GLOB_ONLYDIR) ?: [] as $sub) {
		array_map('unlink', glob($sub . '/*') ?: []);
		rmdir($sub);
	}
	rmdir($dir);
}
echo "DHCPv6 interface page checks passed.\n";
