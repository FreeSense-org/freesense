<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormConditions;
use FreeSense\Http\FormError;
use FreeSense\Http\Interfaces\WanAddressForm;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\WanAddress;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

function expectWanForm(bool $result): void {
	if (!$result) { throw new RuntimeException('Unexpected WAN form transaction.'); }
}
function deniedWanForm(Closure $operation, int $status): void {
	try { $operation(); } catch (FormError $error) { expectWanForm($error->status === $status); return; }
	throw new RuntimeException('A refused WAN form transaction succeeded.');
}
$directory = sys_get_temp_dir() . '/freesense-wan-form-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$store->initialize();
	$store->save('<freesense format="2.0"><interfaces><lan><if>em0</if><enable/></lan>'
		. '<wan><if>em1</if><enable/><descr>Transit</descr></wan></interfaces><unbound><enable/></unbound></freesense>');
	$collector = IfconfigFixture::collector(static fn(): string => "em0: flags=8843<UP,RUNNING> mtu 1500\nem1: flags=8843<UP,RUNNING> mtu 1500\n");
	$form = new WanAddressForm($collector);
	$fields = $form->schema();
	$base = WanAddress::draft($store->document());
	expectWanForm($base['mode'] === null && $base['device'] === 'em1');
	$guard = static function (DOMDocument $doc): void { expectWanForm($doc->documentElement->tagName === 'freesense'); };
	$static = ['revision' => $base['revision'], 'mode' => 'static', 'device' => 'em1', 'cidr' => '198.51.100.8/24', 'gateway' => '198.51.100.1'];
	$dhcp = ['revision' => $base['revision'], 'mode' => 'dhcp', 'device' => 'em1'];
	expectWanForm(FormConditions::errors($fields['checks'], $static) === [] && FormConditions::errors($fields['checks'], $dhcp) === []);
	expectWanForm(array_keys(FormConditions::errors($fields['checks'], $dhcp + ['cidr' => '192.0.2.2/24'])) === ['cidr']);
	expectWanForm(array_keys(FormConditions::errors($fields['checks'], ['mode' => 'static'])) === ['cidr','gateway']);
	$before = $store->read();
	deniedWanForm(fn() => $form->execute($store, $static, static fn() => throw new FormError(403, 'forbidden', 'Access changed.')), 403);
	expectWanForm($store->read() === $before);
	deniedWanForm(fn() => $form->execute($store, array_replace($static, ['device' => 'em0']), $guard), 422);
	expectWanForm($store->read() === $before);
	// A concurrent unrelated configuration change survives a request holding an older WAN revision.
	$store->save(str_replace('Transit', 'Updated label', $before));
	$saved = $form->execute($store, $static, $guard);
	expectWanForm($saved['mode'] === 'static' && $saved['cidr'] === $static['cidr'] && $saved['gateway'] === $static['gateway']);
	expectWanForm(str_contains($store->read(), '<descr>Updated label</descr>') && str_contains($store->read(), '<unbound><enable/></unbound>'));
	$staticXml = $store->read();
	deniedWanForm(fn() => $form->execute($store, $dhcp, $guard), 409);
	expectWanForm($store->read() === $staticXml);
	$dhcp['revision'] = $saved['revision'];
	$changed = $form->execute($store, $dhcp, $guard);
	expectWanForm($changed['mode'] === 'dhcp' && !isset($changed['gateway']) && !str_contains($store->read(), '<subnet>'));
	// The console and HTTP share the same field revision and check the current assignment under lock.
	(new WanAddress($store, $collector))->save('em1', '203.0.113.2/30', '203.0.113.1');
	deniedWanForm(fn() => $form->execute($store, array_replace($dhcp, ['revision' => $changed['revision']]), $guard), 409);
	foreach ([ApiPermission::WanSettings, ApiPermission::EditWanSettings] as $permission) {
		expectWanForm(!$permission->permits(['page-status-interfaces'], ['interfaces.wan:write']));
		expectWanForm(!$permission->permits(['page-interfaces'], ['status:read']));
		expectWanForm($permission->permits(['page-interfaces'], ['interfaces.wan:write']));
	}
	expectWanForm(!ApiPermission::EditWanSettings->permits(['page-interfaces'], ['interfaces.wan:read']));
} finally {
	foreach (['config.xml','config.lock','config-history.json'] as $file) {
		if (is_file("$directory/$file")) { unlink("$directory/$file"); }
	}
	rmdir($directory);
}
echo "WAN saved draft, field relationships, grants, competing revisions and locked authorization passed.\n";
