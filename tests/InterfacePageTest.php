<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\Interfaces\InterfaceSettingsForm;
use FreeSense\Http\Interfaces\InterfaceSettingsPage;
use FreeSense\Http\MenuCatalog;
use FreeSense\Http\MenuFacts;
use FreeSense\Http\PageCatalog;
use FreeSense\Auth\ApiPermission;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

function expectPage(bool $condition, string $message): void {
	if (!$condition) {
		throw new RuntimeException($message);
	}
}
function refusePage(callable $operation, int $code, ?string $field = null, ?string $text = null): void {
	try {
		$operation();
	} catch (FormError $error) {
		expectPage($error->status === $code && ($field === null || isset($error->fields[$field]))
			&& ($text === null || str_contains($error->getMessage() . implode(' ', $error->fields), $text)),
			'Wrong interface diagnostic: ' . $error->status . ' ' . $error->getMessage() . ' ' . json_encode($error->fields));
		return;
	}
	throw new RuntimeException('Expected interface refusal at line ' . debug_backtrace()[0]['line'] . '.');
}

$dir = realpath(sys_get_temp_dir()) . '/freesense-interface-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$interfaces = '<interfaces><lan><if>em0</if><enable/><descr>Office</descr><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
		. '<wan><if>em1</if><enable/><ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4></wan>'
		. '<opt1><if>em2</if><enable/></opt1><opt2><if>em3</if><enable/><ipaddr>pppoe</ipaddr></opt2>'
		. '<opt3><if>em9</if><enable/></opt3></interfaces>';
	$rest = '<system><hostname>keep</hostname></system><aliases><alias><name>Printers</name></alias></aliases>'
		. '<firewall><rule id="11111111111111111111111111111111" interface="opt1" action="pass"/></firewall>';
	$store->save('<freesense format="2.0">' . $interfaces . $rest . '</freesense>');
	$collector = IfconfigFixture::collector(static fn(): string => implode("\n", [
		'em0: flags=8843<UP,BROADCAST,RUNNING> metric 0 mtu 1500', "\tether 52:54:00:00:00:01", "\tinet 192.0.2.1 netmask 0xffffff00 broadcast 192.0.2.255",
		'em1: flags=8843<UP,BROADCAST,RUNNING> metric 0 mtu 1500', "\tether 52:54:00:00:00:02",
		'em2: flags=8843<UP,BROADCAST,RUNNING> metric 0 mtu 9000', "\tether 52:54:00:00:00:03",
		'em3: flags=8843<UP,BROADCAST,RUNNING> metric 0 mtu 1500', "\tether 52:54:00:00:00:04",
	]));
	$page = new InterfaceSettingsPage($collector);
	$data = fn(array $query = []): array => $page->read($store, $store->document(), InterfaceSettingsForm::PATH, $query)->packet()['body']['data'];
	$authorize = static function () use ($dir): void {
		$lock = fopen($dir . '/config.lock', 'r+');
		expectPage(!flock($lock, LOCK_EX | LOCK_NB), 'Interface edit was authorized outside its configuration lock.');
		fclose($lock);
	};
	$save = function (string $role, array $change) use ($data, $store, $authorize, $collector): array {
		$state = $data(['if' => $role]);
		$values = ['revision' => $state['revision'], 'role' => $role, 'enable' => $state['enabled'], 'descr' => $state['description'] ?: $state['label'],
			'type' => $state['type'], 'cidr' => $state['cidr'], 'gateway' => $state['gateway'],
			'blockpriv' => $state['blockpriv'], 'blockbogons' => $state['blockbogons']] + $state['ipv6Settings'];
		return InterfaceSettingsForm::Save->execute($store, $change + $values, $authorize, $collector);
	};

	// Overview and single interface.
	$list = $data()['interfaces'];
	expectPage(array_column($list, 'role') === ['lan', 'wan', 'opt1', 'opt2', 'opt3'] && !isset($list[0]['usage']) && $list[1]['ipv4'] === 'DHCP', 'Wrong overview.');
	$lan = $data(['if' => 'lan']);
	expectPage($lan['type'] === 'static' && $lan['cidr'] === '192.0.2.1/24' && $lan['label'] === 'Office' && $lan['device'] === 'em0' && $lan['present']
		&& $lan['link']['mac'] === '52:54:00:00:00:01' && $lan['link']['state'] === 'up' && $lan['lockedEnabled'] && !$lan['gatewayEditable'], 'Wrong LAN read.');
	expectPage($data(['if' => 'wan'])['type'] === 'dhcp' && $data(['if' => 'wan'])['gatewayEditable'], 'Wrong WAN read.');
	$later = $data(['if' => 'opt2']);
	expectPage($later['type'] === 'pppoe' && $later['ppp'] === null && $data(['if' => 'opt1'])['usage'][0]['area'] === 'Firewall rules', 'Wrong later type or usage.');
	expectPage($data(['if' => 'opt3'])['present'] === false, 'A missing port reads as present.');
	$missing = $page->read($store, $store->document(), InterfaceSettingsForm::PATH, ['if' => 'opt7']);
	expectPage($missing->packet()['status'] === 404 && $page->read($store, $store->document(), InterfaceSettingsForm::PATH, ['if' => '../x'])
		->packet()['status'] === 404, 'Unknown interface was served.');

	// Writes keep the rest of the configuration.
	$base = $store->read();
	$saved = $save('opt1', ['descr' => 'Guest WiFi', 'type' => 'static', 'cidr' => '198.51.100.1/24']);
	expectPage($saved['label'] === 'Guest WiFi' && $saved['cidr'] === '198.51.100.1/24' && str_contains($saved['message'], 'Guest WiFi'), 'Wrong saved state.');
	expectPage(str_replace('<opt1><if>em2</if><enable/><descr>Guest WiFi</descr><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></opt1>',
		'<opt1><if>em2</if><enable/></opt1>', rtrim(preg_replace('/\A<\?xml[^>]*\?>\n/', '', $store->read()))) === $base,
		'An interface save changed more than its record.');
	// Refusals leave the file untouched.
	$base = $store->read();
	refusePage(fn() => $save('opt1', ['descr' => 'Office']), 422, 'descr', 'already exists');
	refusePage(fn() => $save('opt1', ['descr' => 'Printers']), 422, 'descr', 'alias');
	refusePage(fn() => $save('opt1', ['descr' => 'any']), 422, 'descr', 'reserved');
	refusePage(fn() => $save('opt1', ['descr' => '1234']), 422, 'descr', 'numbers');
	refusePage(fn() => $save('opt1', ['descr' => 'Bad<name']), 422, 'descr');
	refusePage(fn() => $save('opt1', ['descr' => str_repeat('a', 26)]), 422, 'descr');
	refusePage(fn() => $save('opt1', ['descr' => 'lan']), 422, 'descr');
	refusePage(fn() => $save('opt1', ['cidr' => '192.0.2.77/24']), 422, 'cidr', 'overlaps');
	refusePage(fn() => $save('opt1', ['cidr' => 'nope']), 422, 'cidr');
	// 1.2: a static optional interface may name its upstream gateway (it becomes an uplink); it must be on the subnet.
	refusePage(fn() => $save('opt1', ['gateway' => '203.0.113.254']), 422, 'gateway');
	refusePage(fn() => $save('lan', ['gateway' => '192.0.2.254']), 422, 'gateway');
	refusePage(fn() => $save('opt1', ['enable' => false]), 422, 'enable', 'Firewall rules');
	refusePage(fn() => $save('lan', ['enable' => false]), 422, 'enable', 'stay enabled');
	refusePage(fn() => $save('opt3', ['type' => 'dhcp']), 422, 'type', 'not present');
	refusePage(fn() => $save('opt1', ['type' => 'keep']), 422, 'type');
	refusePage(fn() => $save('opt1', ['revision' => str_repeat('0', 64)]), 409);
	refusePage(fn() => InterfaceSettingsForm::Save->execute($store,
		['revision' => 'x', 'role' => 'opt1', 'enable' => true, 'descr' => 'x', 'type' => 'none', 'cidr' => '', 'gateway' => '', 'blockpriv' => false,
		'blockbogons' => false],
		static fn() => throw new FormError(403, 'forbidden', 'Denied.'), $collector), 403);
	expectPage($store->read() === $base, 'A refused save changed the configuration.');

	// A PPPoE type saved without its PPP section stays as stored; other fields change.
	$kept = $save('opt2', ['descr' => 'Uplink2']);
	expectPage($kept['type'] === 'pppoe' && str_contains($store->read(), '<ipaddr>pppoe</ipaddr>'), 'A kept type was changed.');
	// Disable an unused OPT, set DHCP, set none.
	$off = $save('opt2', ['enable' => false]);
	expectPage(!$off['enabled'] && !str_contains($store->read(), '<opt2><if>em3</if><enable/>'), 'Disabling an unused interface failed.');
	$on = $save('opt2', ['enable' => true, 'type' => 'dhcp']);
	expectPage($on['enabled'] && $on['type'] === 'dhcp' && !str_contains($store->read(), 'pppoe'), 'Enabling with DHCP failed.');
	// D4: PPPoE on the interface page creates and links the PPP record (if = pppoe0, ports = em3); leaving it restores the port.
	$ppp = $save('opt2', ['type' => 'pppoe', 'ppp' => ['username' => 'user@isp', 'password' => 'pw', 'provider' => '', 'idletimeout' => ''], 'pppReset' => ['type' => '']]);
	expectPage($ppp['type'] === 'pppoe' && $ppp['device'] === 'pppoe0' && $ppp['ppp']['port'] === 'em3' && $ppp['ppp']['hasPassword']
		&& str_contains($store->read(), '<ports>em3</ports>') && str_contains($store->read(), '<if>pppoe0</if>'), 'Choosing PPPoE did not link a PPP record.');
	refusePage(fn() => $save('opt2', ['type' => 'pptp', 'ppp' => ['username' => 'u', 'password' => 'p', 'gateway' => '']]), 422, 'ppp');
	$back = $save('opt2', ['type' => 'dhcp']);
	expectPage($back['type'] === 'dhcp' && $back['device'] === 'em3' && str_contains($store->read(), '<if>pppoe0</if>'), 'Leaving PPPoE did not restore the port.');
	$none = $save('opt2', ['type' => 'none']);
	expectPage($none['type'] === 'none' && !str_contains($store->read(), '<opt2><if>em3</if><enable/><descr>Uplink2</descr><ipaddr'), 'Removing the address failed.');
	// LAN address change keeps LAN enabled; WAN static through WanAddress with a gateway.
	$newLan = $save('lan', ['cidr' => '192.0.2.5/25']);
	expectPage($newLan['cidr'] === '192.0.2.5/25' && str_contains($store->read(), '<subnet>25</subnet>'), 'LAN address change failed.');
	refusePage(fn() => $save('wan', ['type' => 'static', 'cidr' => '203.0.113.10/24', 'gateway' => '']), 422, 'gateway');
	refusePage(fn() => $save('wan', ['type' => 'static', 'cidr' => '203.0.113.10/24', 'gateway' => '198.51.100.1']), 422, 'gateway');
	$wan = $save('wan', ['type' => 'static', 'cidr' => '203.0.113.10/24', 'gateway' => '203.0.113.1']);
	expectPage($wan['type'] === 'static' && $wan['gateway'] === '203.0.113.1' && $wan['cidr'] === '203.0.113.10/24', 'WAN static failed.');
	$wanDhcp = $save('wan', ['type' => 'dhcp', 'cidr' => '', 'gateway' => '']);
	expectPage($wanDhcp['type'] === 'dhcp' && $wanDhcp['gateway'] === '', 'WAN DHCP failed.');
	expectPage(str_contains($store->read(), '<system><hostname>keep</hostname></system>') && str_contains($store->read(), $rest), 'Unrelated sections changed.');

	// Reserved Networks: the pinned `blockpriv` and `blockbogons` elements (presence means on) round-trip, and a plain save keeps them as saved.
	expectPage($data(['if' => 'wan'])['blockpriv'] === false && $data(['if' => 'wan'])['blockbogons'] === false, 'Options read as set without their elements.');
	$both = $save('wan', ['blockpriv' => true, 'blockbogons' => true]);
	expectPage($both['blockpriv'] === true && $both['blockbogons'] === true
		&& preg_match('~<wan>.*<blockpriv(?:/>|></blockpriv>).*<blockbogons(?:/>|></blockbogons>).*</wan>~s', $store->read()) === 1,
		'Reserved Networks were not saved.');
	$resave = $save('wan', ['descr' => 'WAN']);
	expectPage($resave['blockpriv'] === true && $resave['blockbogons'] === true && preg_match_all('~<blockpriv(?:/>|></blockpriv>)~', $store->read()) === 1
		&& preg_match_all('~<blockbogons(?:/>|></blockbogons>)~', $store->read()) === 1, 'A re-save changed the Reserved Networks.');
	$one = $save('wan', ['blockbogons' => false]);
	expectPage($one['blockpriv'] === true && $one['blockbogons'] === false && !str_contains($store->read(), '<blockbogons'), 'Clearing one option touched the other.');
	$store->save(preg_replace('~<blockpriv(?:/>|></blockpriv>)~', '<blockpriv>yes</blockpriv>', $store->read()));
	$imported = $save('wan', ['descr' => 'WAN2']);
	expectPage($imported['blockpriv'] === true && str_contains($store->read(), '<blockpriv>yes</blockpriv>'), 'An imported option with text was rewritten.');
	$cleared = $save('wan', ['blockpriv' => false]);
	expectPage($cleared['blockpriv'] === false && !str_contains($store->read(), '<blockpriv'), 'Clearing blockpriv failed.');
	$lanOnly = $save('lan', ['blockpriv' => true]);
	expectPage($lanOnly['blockpriv'] === true && $data(['if' => 'opt1'])['blockpriv'] === false
		&& !str_contains(substr($store->read(), (int)strpos($store->read(), '<opt1>')), '<blockpriv'), 'LAN option leaked.');
	$schema = InterfaceSettingsForm::Save->schema()['fields'];
	expectPage(($schema['blockpriv']['label'] ?? '') === 'Block private networks and loopback addresses' && ($schema['blockbogons']['label'] ?? '') === 'Block bogon networks'
		&& $schema['blockpriv']['type'] === 'boolean' && $schema['blockbogons']['required'] === true, 'The form schema lacks the pinned labels.');

	// The page and the menu.
	$catalog = PageCatalog::standard();
	$match = $catalog->match('/api/v1/interfaces/settings');
	expectPage($match?->page->id === 'interface-settings' && $match->page->readGrant === ApiPermission::WanSettings
		&& $catalog->match('/interfaces/assignments')?->page->id === 'interface-assignments'
		&& $catalog->match('/assets/interfaces/interface.js') !== null, 'The interface pages are not catalogued.');
	expectPage(array_keys($match->page->query('if=wan')) === ['if'], 'The page does not accept ?if=.');
	$facts = new class implements MenuFacts {
		public function holds(string $condition): bool { return false; }
		public function interfaces(): array { return [['id' => 'wan', 'label' => 'WAN'], ['id' => 'lan', 'label' => 'LAN'], ['id' => 'opt1', 'label' => 'Guest']]; }
	};
	$registered = [['id' => 'interface-settings', 'path' => '/interfaces/settings', 'title' => 'Interfaces', 'module' => '/assets/interfaces/interface.js',
		'subPaths' => [], 'menuSection' => 'Interfaces', 'menuParent' => null, 'allowed' => ['read' => true, 'edit' => false]]];
	$items = [];
	foreach (MenuCatalog::standard()->navigation([], $facts, $registered) as $section) {
		foreach ($section['groups'] as $group) {
			foreach ($group['items'] as $item) {
				$items[$item['id']] = $item;
			}
		}
	}
	foreach (['wan', 'lan', 'opt1'] as $role) {
		expectPage($items['interfaces-' . $role]['ported'] === true && $items['interfaces-' . $role]['path'] === '/interfaces/settings?if=' . $role
			&& $items['interfaces-' . $role]['allowed']['read'] === true, "The $role entry does not open the interface page.");
	}
	echo "Interface page: overview, IPv4 types, WAN gateway, guards, kept types, unrelated configuration and menu links passed.\n";
} finally {
	foreach (array_diff(scandir($dir), ['.', '..']) as $file) {
		unlink($dir . '/' . $file);
	}
	rmdir($dir);
}
