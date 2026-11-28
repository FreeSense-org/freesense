<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Http\Interfaces\NicStatusRoutes;
use FreeSense\Network\Interfaces\{InterfaceAssignment, InterfaceSnapshot};
use FreeSense\Network\Nic\{NicStatus, NicStatusFactory};
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Web\InterfaceWidget;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

function verify(bool $result, string $message): void {
	if (!$result) {
		throw new RuntimeException($message);
	}
}
function fixture(string $file): array {
	return json_decode(file_get_contents(__DIR__ . '/fixtures/' . $file . '.json'), true, flags: JSON_THROW_ON_ERROR);
}
$text = file_get_contents(__DIR__ . '/fixtures/interfaces.txt');
verify(IfconfigFixture::snapshot($text)->devices === fixture('interfaces'), '12-interface reference snapshot');
$bare = IfconfigFixture::snapshot("em0: flags=1<UP> mtu 1500\nenc0: flags=0 mtu 1536\n\tgroups: enc\n")->devices;
verify($bare['enc0']['groups'] === ['enc'] && !isset($bare['em0']['groups']), 'bare zero flags start a new record');
$minimal = InterfaceSnapshot::fromRows([['name' => 'em0', 'flags' => ['UP'], 'mtu' => 1500, 'addresses' => [
	['family' => 'inet', 'address' => '192.0.2.1', 'prefix' => 24, 'broadcast' => '192.0.2.255'],
	['family' => 'inet6', 'address' => 'fd12::1', 'prefix' => 64],
	['family' => 'inet6', 'address' => 'fe80::1%em0', 'prefix' => 64, 'flags' => ['tentative', 'autoconf', 'bogus']],
	['family' => 'inet6', 'address' => 'not-an-address', 'prefix' => 64],
	['family' => 'link', 'address' => '00:00:00:00:00:00'],
]], 'garbage', ['name' => '']]);
verify($minimal->devices === ['em0' => ['flags' => ['UP'], 'mtu' => 1500, 'inet' => [['address' => '192.0.2.1', 'prefix' => 24]],
	'inet6' => [['address' => 'fd12::1', 'prefix' => 64, 'scope' => 'ula', 'flags' => []],
		['address' => 'fe80::1', 'prefix' => 64, 'scope' => 'link', 'flags' => ['tentative', 'autoconf']]]]]
	&& $minimal->nd6Options === [], 'absent optional fields leave their keys out');
$full = InterfaceSnapshot::fromRows([['name' => 'lagg0', 'flags' => [], 'mtu' => 1500, 'nd6_options' => ['PERFORMNUD'], 'ssid' => 'Lab', 'channel' => 11,
	'vlan' => ['tag' => 20, 'proto' => '802.1q', 'pcp' => null, 'parent' => 'em0'],
	'lagg' => ['proto' => 'lacp', 'ports' => [['name' => 'em1', 'flags' => ['ACTIVE']], ['name' => 'em2']]],
	'sfp' => ['plugged' => 'SFP', 'rx_power' => [-2.5]], 'media' => ['status' => 'active', 'type' => 'Ethernet', 'subtype' => '1000baseT', 'options' => ['full-duplex']]]]);
verify($full->devices['lagg0'] === ['flags' => [], 'mtu' => 1500, 'inet' => [], 'inet6' => [], 'media' => 'Ethernet autoselect (1000baseT <full-duplex>)', 'status' => 'active',
	'vlan' => ['tag' => 20, 'proto' => '802.1q', 'pcp' => null, 'parent' => 'em0'],
	'lagg' => ['proto' => 'lacp', 'hash' => '', 'ports' => [['name' => 'em1', 'flags' => ['ACTIVE']], ['name' => 'em2', 'flags' => []]]],
	'ssid' => 'Lab', 'channel' => 11, 'sfp' => ['plugged' => 'SFP', 'rx_power' => [-2.5]]]
	&& $full->nd6Options === ['lagg0' => ['PERFORMNUD']], 'optional fields map to the snapshot shape');
$one = (new SnapshotCollector((function (): FakeSystemFacts {
	$facts = new FakeSystemFacts();
	$facts->interfaceRows = [['name' => 'em0', 'flags' => [], 'mtu' => 1], ['name' => 'em1', 'flags' => [], 'mtu' => 2]];
	return $facts;
})()));
verify(array_keys($one->collect()->devices) === ['em0', 'em1'] && array_keys($one->collect('em1')->devices) === ['em1']
	&& $one->collect('em9')->devices === [], 'one device narrows the same list');

$calls = 0;
$collector = IfconfigFixture::collector(static function () use (&$calls, $text): string {
	++$calls;
	return $text;
});
$assignments = [];
foreach (fixture('assignments') as $id => $fields) {
	$assignments[$id] = InterfaceAssignment::fromConfig($id, $fields, $fields['device'] ?? $fields['if']);
}
$info = static fn(InterfaceAssignment $if): array => ['inbytespass' => '200', 'rssi' => '-53', 'cell_signal' => 4, 'dhcplink' => 'up'];
$service = new NicStatus($assignments, $collector, static fn(): array => [], $info, new \FreeSense\Network\Dhcp6\Dhcp6Lease(sys_get_temp_dir() . "/fs-no-dhcp6-leases"));
$routes = new NicStatusRoutes($service, static fn(string $page, string $scope): bool => $page === 'status_interfaces.php' && $scope === 'status:read');
$denied = new NicStatusRoutes($service, static fn(): bool => false);
$base = '/api/v1/status/nics';
verify($denied->handle('GET', $base)[0] === 403 && $denied->handle('GET', "$base/wan")[0] === 403, 'privileges on list and detail');
verify((new InterfaceWidget($denied))->listing() === '' && (new InterfaceWidget($denied))->detail('wan') === '', 'dashboard denies same reads');
verify($routes->handle('GET', "$base/no-assignment")[0] === 404, 'unknown assignment');
verify($routes->handle('POST', $base)[0] === 405 && $routes->handle('GET', $base, ['if' => []])[0] === 400, 'method and filter');
verify($calls === 0, 'refusals precede collection');
verify($collector->collect('-a')->devices === [] && $collector->collect("lo0\n")->devices === [] && $calls === 0, 'refuse invalid device');
[$status, $body] = $routes->handle('GET', $base);
verify($status === 200 && $body['data'] === fixture('entries'), 'all fields of six reference entries');
verify($calls === 1, 'one base read');
$alreadyObserved = IfconfigFixture::snapshot($text);
verify($service->listing(snapshot: $alreadyObserved) === $body['data'] && $calls === 1,
	'reuse the device observation that verified the management permit');
$filter = $routes->handle('GET', $base, ['if' => ' lan,wan,missing,wan ']);
verify(array_column($filter[1]['data'], 'name') === ['wan','lan'], 'filter preserves assignment order');
[$status, $body] = $routes->handle('GET', "$base/opt1");
$detail = $body['data'];
verify($status === 200 && $detail['wireless']['ssid'] === 'Office WiFi' && $detail['wireless']['rssi'] === '-53', 'wireless detail');
verify($detail['pf']['in_bytes_pass'] === 200 && $detail['cellular']['signal'] === '4' && $detail['dhcp_running'] === true, 'detail diagnostics');
verify($calls === 4, 'the detail reads the list once and its own device once');
verify($routes->handle('GET', "$base/opt4")[1]['data']['link']['state'] === 'down', 'disappearing assigned device');
$widget = new InterfaceWidget($routes);
verify(str_contains($widget->listing(['opt1']), 'Office &lt;WiFi&gt;') && !str_contains($widget->listing(['opt4'], false), 'Missing port'), 'list rendering and down filter');
verify(str_contains($widget->detail('wan'), '203.0.113.10/24') && !str_contains($widget->detail('wan'), '2001:db8:10::77'), 'detail rendering and detached address');
$xml = '<freesense format="2.0"><interfaces><wan><enable/><descr>internet</descr><if>igc0</if><gateway>isp</gateway></wan>'
	. '<lan><if>igc1</if></lan></interfaces><gateways><gateway_item><name>isp</name>'
	. '<gateway>192.0.2.1</gateway></gateway_item></gateways></freesense>';
$doc = new DOMDocument();
$doc->loadXML($xml);
$list = NicStatusFactory::fromDocument($doc, $collector)->listing();
verify(count($list) === 1 && $list[0]['description'] === 'INTERNET' && $list[0]['gateway']['ipv4'] === '192.0.2.1',
	'enabled interfaces, normalized description, configured gateway');
echo "NIC snapshot, projections, routes, widgets and configuration OK\n";
