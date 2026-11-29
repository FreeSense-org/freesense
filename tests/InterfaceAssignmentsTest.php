<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\Interfaces\InterfaceAssignmentForm;
use FreeSense\Http\Interfaces\InterfaceAssignmentsPage;
use FreeSense\Network\Interfaces\InterfaceAssignments;
use FreeSense\Network\Interfaces\InterfaceUsage;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

function expectAssign(bool $condition, string $message): void {
	if (!$condition) {
		throw new RuntimeException($message);
	}
}
function refuseAssign(callable $operation, int $code, ?string $field = null, ?string $text = null): void {
	try {
		$operation();
	} catch (FormError $error) {
		expectAssign($error->status === $code && ($field === null || isset($error->fields[$field]))
			&& ($text === null || str_contains($error->getMessage() . implode(' ', $error->fields), $text)),
			'Wrong assignment diagnostic: ' . $error->status . ' ' . $error->getMessage() . ' ' . json_encode($error->fields));
		return;
	}
	throw new RuntimeException('Expected assignment refusal.');
}

$dir = realpath(sys_get_temp_dir()) . '/freesense-assignments-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$interfaces = '<interfaces><lan><if>em0</if><enable/><descr>Office</descr><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
		. '<wan><if>em1</if><enable/><ipaddr>dhcp</ipaddr></wan>'
		. '<opt1><if>em2</if><disabled/></opt1><opt3><if>em3</if><device>em4</device><enable/></opt3>'
		. '<opt4><if>em5</if><enable/><descr>Guest</descr></opt4></interfaces>';
	$rest = '<system><hostname>keep</hostname></system><dhcpd><lan><enable/></lan><opt4><enable/></opt4></dhcpd>'
		. '<virtualip><vip><mode>ipalias</mode><interface>opt3</interface><subnet>198.51.100.5</subnet></vip></virtualip>'
		. '<interface_groups><group><name>Trusted</name><member>lan</member></group></interface_groups>'
		. '<firewall><rule id="11111111111111111111111111111111" interface="lan" action="pass"/></firewall>';
	$store->save('<freesense format="2.0">' . $interfaces . $rest . '</freesense>');

	$ports = ['em0', 'em1', 'em2', 'em3', 'em4', 'em5', 'em6', 'em7', 'lo0', 'tun_wg0'];
	$reads = 0;
	$collector = IfconfigFixture::collector(static function () use (&$ports, &$reads): string {
		++$reads;
		$lines = [];
		foreach ($ports as $name) {
			$lines[] = "$name: flags=8843<UP,BROADCAST,RUNNING> metric 0 mtu 1500";
			$lines[] = "\tether 52:54:00:00:00:" . sprintf('%02x', strlen($name) + ord($name[-1]));
		}
		$lines[] = 'em9: flags=8049<UP,LOOPBACK,RUNNING> metric 0 mtu 16384';
		return implode("\n", $lines);
	});
	// The router builds the page without a prefix: it must be the installation root, where package registrations live.
	$default = (new ReflectionProperty(InterfaceAssignmentsPage::class, 'prefix'))->getValue(new InterfaceAssignmentsPage($collector));
	expectAssign(realpath($default) === realpath(dirname(__DIR__) . '/src/usr/local'), 'The default prefix misses installed packages: ' . $default);
	$page = new InterfaceAssignmentsPage($collector, $dir);
	$read = fn(): array => $page->read($store, $store->document(), InterfaceAssignmentForm::PATH)->packet()['body']['data'];
	$first = $read();
	$byRole = array_column($first['assignments'], null, 'role');
	expectAssign(array_keys($byRole) === ['lan', 'wan', 'opt1', 'opt3', 'opt4'] && $first['nextRole'] === 'opt2', 'Wrong rows or next role.');
	expectAssign($byRole['lan']['label'] === 'Office' && $byRole['wan']['label'] === 'WAN' && $byRole['lan']['ipv4'] === '192.0.2.1/24'
		&& $byRole['wan']['ipv4'] === 'DHCP' && !$byRole['opt1']['enabled'] && $byRole['opt3']['device'] === 'em4', 'Wrong labels or addresses.');
	expectAssign($byRole['lan']['mac'] !== '' && $byRole['lan']['link'] === 'up' && $byRole['opt3']['present'], 'Observed ports are missing.');
	expectAssign($first['availableDevices'] === ['em6', 'em7'] && in_array('lo0', array_column($first['ports'], 'name'), true) === false
		&& !in_array('em9', array_column($first['ports'], 'name'), true), 'Wrong free ports.');
	expectAssign(array_column($byRole['lan']['usage'], 'area') === ['DHCP server', 'Interface groups', 'Firewall rules'],
		'LAN usage not found: ' . json_encode($byRole['lan']['usage']));
	expectAssign(array_column($byRole['opt3']['usage'], 'area') === ['Virtual IPs'] && array_column($byRole['opt4']['usage'], 'area') === ['DHCP server']
		&& $byRole['opt1']['usage'] === [] && $byRole['opt1']['deletable'] && !$byRole['opt4']['deletable'] && !$byRole['lan']['deletable'], 'Wrong usage or delete flags.');
	expectAssign(in_array('Interface groups', array_column($byRole['lan']['usage'], 'area'), true), 'Group membership not detected.');

	$authorize = static function () use ($dir): void {
		$lock = fopen($dir . '/config.lock', 'r+');
		expectAssign(!flock($lock, LOCK_EX | LOCK_NB), 'Assignment was authorized outside its configuration lock.');
		fclose($lock);
	};
	$form = fn(InterfaceAssignmentForm $command, array $values): array => $command->execute($store, $values, $authorize, $dir, $collector);
	$before = $store->read();
	$requests = $reads;
	refuseAssign(fn() => InterfaceAssignmentForm::Add->execute($store, ['revision' => $first['revision'], 'device' => 'em6'],
		static fn() => throw new FormError(403, 'forbidden', 'Denied.'), $dir, $collector), 403);
	expectAssign($requests === $reads && $store->read() === $before, 'Denied writer enumerated ports or touched the configuration.');

	// Add.
	foreach (['em1', 'em2', 'em4', 'em99', 'lo0', 'em9', 'tun_wg0'] as $blocked) {
		refuseAssign(fn() => $form(InterfaceAssignmentForm::Add, ['revision' => $first['revision'], 'device' => $blocked]), 422, 'device');
	}
	$ports[] = 'em10';
	refuseAssign(fn() => $form(InterfaceAssignmentForm::Add, ['revision' => $first['revision'], 'device' => 'em6']), 409);
	array_pop($ports);
	$created = $form(InterfaceAssignmentForm::Add, ['revision' => $first['revision'], 'device' => 'em6']);
	expectAssign($created === ['role' => 'opt2', 'device' => 'em6'], 'Wrong added interface.');
	$after = $store->read();
	expectAssign(str_contains($after, '<system><hostname>keep</hostname></system>') && str_contains($after, $rest) && str_contains($after, '<opt2><if>em6</if><enable/></opt2>'),
		'Adding changed unrelated configuration.');
	$second = $read();
	expectAssign($second['nextRole'] === 'opt5' && $second['availableDevices'] === ['em7'] && $second['revision'] !== $first['revision'], 'Add did not update the view.');
	refuseAssign(fn() => $form(InterfaceAssignmentForm::Add, ['revision' => $first['revision'], 'device' => 'em7']), 409);

	// Change ports: moves, swaps and refusals.
	$save = fn(array $map, ?string $revision = null): array => $form(InterfaceAssignmentForm::Save, ['revision' => $revision ?? $read()['revision'],
		'ports' => array_map(static fn(string $role, string $device): array => ['role' => $role, 'device' => $device], array_keys($map), $map)]);
	refuseAssign(fn() => $save(['opt4' => 'em7', 'opt2' => 'em7']), 422, 'ports', 'more than one');
	refuseAssign(fn() => $save(['opt4' => 'em0']), 422, 'ports', 'another interface');
	refuseAssign(fn() => $save(['opt4' => 'em99']), 422, 'ports', 'not available');
	refuseAssign(fn() => $save(['opt4' => 'lo0']), 422, 'ports');
	refuseAssign(fn() => $save(['opt9' => 'em7']), 422, 'ports');
	refuseAssign(fn() => $save(['opt4' => 'em7'], $first['revision']), 409);
	$unchanged = $store->read();
	expectAssign($unchanged === $after, 'A refused save changed the configuration.');
	$moved = $save(['opt4' => 'em7']);
	expectAssign($moved['changed'] === ['opt4' => 'em7'], 'Wrong changed ports.');
	expectAssign(str_replace('<opt4><if>em7</if>', '<opt4><if>em5</if>', $store->read()) === $after, 'A port move changed more than the port.');
	// A swap and the removal of a logical device override.
	$swapped = $save(['lan' => 'em1', 'wan' => 'em0']);
	expectAssign($swapped['changed'] === ['lan' => 'em1', 'wan' => 'em0'], 'A swap was refused.');
	$override = $save(['opt3' => 'em5']);
	expectAssign(str_contains($store->read(), '<opt3><if>em5</if><enable/></opt3>') && !str_contains($store->read(), 'em4'), 'A port change kept the device override.');
	// WireGuard can be assigned only when its package is installed.
	refuseAssign(fn() => $save(['opt1' => 'tun_wg0']), 422, 'ports');

	// Delete.
	$view = $read();
	refuseAssign(fn() => $form(InterfaceAssignmentForm::Delete, ['revision' => $view['revision'], 'role' => 'wan']), 422, 'role', 'cannot be deleted');
	refuseAssign(fn() => $form(InterfaceAssignmentForm::Delete, ['revision' => $view['revision'], 'role' => 'lan']), 422, 'role', 'cannot be deleted');
	refuseAssign(fn() => $form(InterfaceAssignmentForm::Delete, ['revision' => $view['revision'], 'role' => 'opt4']), 422, 'role', 'DHCP server');
	refuseAssign(fn() => $form(InterfaceAssignmentForm::Delete, ['revision' => $view['revision'], 'role' => 'opt3']), 422, 'role', 'Virtual IPs');
	refuseAssign(fn() => $form(InterfaceAssignmentForm::Delete, ['revision' => $view['revision'], 'role' => 'opt8']), 422, 'role');
	refuseAssign(fn() => $form(InterfaceAssignmentForm::Delete, ['revision' => $first['revision'], 'role' => 'opt1']), 409);
	$beforeDelete = $store->read();
	$deleted = $form(InterfaceAssignmentForm::Delete, ['revision' => $view['revision'], 'role' => 'opt1']);
	expectAssign($deleted === ['role' => 'opt1'] && str_replace('<opt1><if>em2</if><disabled/></opt1>', '', $beforeDelete) === $store->read(),
		'Deleting an unused OPT changed more than its record.');
	$gone = $read();
	expectAssign(!in_array('em2', $gone['assignments'] === [] ? [] : array_column($gone['assignments'], 'device'), true) && in_array('em2', $gone['availableDevices'], true),
		'The deleted port was not released.');

	// Usage detection on its own.
	$doc = $store->document();
	$usage = new InterfaceUsage();
	expectAssign($usage->of($doc, 'opt7') === [], 'Unused role reported as used.');
	expectAssign(InterfaceAssignments::describeUsage([['area' => 'DHCP server', 'count' => 1],
		['area' => 'Firewall rules', 'count' => 3]]) === 'DHCP server, Firewall rules (3)', 'Wrong usage text.');

	$schema = InterfaceAssignmentForm::Save->schema();
	expectAssign($schema['fields']['ports']['type'] === 'list' && $schema['fields']['ports']['maxItems'] === InterfaceAssignmentForm::MAX_ROWS
		&& isset(InterfaceAssignmentForm::Delete->schema()['confirmation']), 'Wrong assignment schemas.');
	$grant = ['page-interfaces-assignnetworkports'];
	expectAssign(ApiPermission::Assignments->permits($grant, ['interfaces.assignments:read'])
		&& !ApiPermission::EditAssignments->permits($grant, ['interfaces.assignments:read'])
		&& !ApiPermission::Assignments->permits(['page-interfaces'], ['interfaces.assignments:write'])
		&& !ApiPermission::EditAssignments->permits([...$grant, 'user-config-readonly'], ['interfaces.assignments:write']),
		'Assignment grant or scope widened.');
	echo "Interface assignments: view, usage, add, change, swap, delete guards, ownership and unrelated configuration passed.\n";
} finally {
	foreach (array_diff(scandir($dir), ['.', '..']) as $file) {
		unlink($dir . '/' . $file);
	}
	rmdir($dir);
}
