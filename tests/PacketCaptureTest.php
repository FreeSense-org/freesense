<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Http\Diagnostics\PacketCaptureForm;
use FreeSense\Network\Diagnostics\Capture\CaptureFilter;
use FreeSense\Network\Diagnostics\Capture\CaptureRunner;
use FreeSense\Network\Diagnostics\Capture\CaptureStore;
use FreeSense\Network\Diagnostics\Capture\PacketCapture;
use FreeSense\Network\Diagnostics\Capture\PcapStream;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function pcapCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

function pcapRefused(callable $run, string $field): void {
	try {
		$run();
	} catch (InvalidField $error) {
		pcapCheck($error->field === $field, "Wrong refusal: {$error->field} {$error->getMessage()}");
		return;
	}
	throw new RuntimeException("Expected a refusal of $field.");
}

$filter = new CaptureFilter(static fn(string $name): ?int => $name === 'ospfigp' ? 89 : null, static fn(string $name): ?int => $name === 'http' ? 80 : null);
$expression = static fn(array $values, bool $vlan = true): string => $filter->expression($values + PacketCaptureForm::defaults(), $vlan);

// Presets.
pcapCheck($expression(['filter' => 'any']) === '', 'Everything.');
pcapCheck($expression(['filter' => 'untagged']) === 'not vlan' && $expression(['filter' => 'untagged'], false) === '', 'Untagged.');
pcapCheck($expression(['filter' => 'tagged']) === 'vlan', 'Tagged.');
pcapRefused(static fn() => $expression(['filter' => 'tagged'], false), 'filter');

// Custom sections.
pcapCheck($expression([]) === '', 'No input captures everything.');
pcapCheck($expression(['tagged_section_match' => 'none']) === 'not vlan', 'Only untagged.');
pcapCheck($expression(['untagged_section_match' => 'none']) === 'vlan', 'Only tagged.');
pcapRefused(static fn() => $expression(['untagged_section_match' => 'none', 'tagged_section_match' => 'none']), 'tagged_section_match');
$got = $expression(['untagged_ipaddress' => '10.1.1.7/24 192.168.1.1', 'untagged_ipaddress_match' => 'any', 'tagged_section_match' => 'none']);
pcapCheck($got === '(((net 10.1.1.0/24) or (host 192.168.1.1))) and (not vlan)', $got);
$got = $expression(['untagged_ethertype_match' => 'arp', 'untagged_port' => 'http 443', 'untagged_port_match' => 'or_any', 'tagged_section_match' => 'none']);
pcapCheck($got === '(((arp)) or ((port 80) or (port 443))) and (not vlan)', $got);
$got = $expression(['untagged_protocol' => 'ospfigp 17 tcp', 'untagged_protocol_match' => 'none', 'tagged_section_match' => 'none']);
pcapCheck($got === '((not (proto 89) and not (proto 17) and not (proto 6))) and (not vlan)', $got);
$got = $expression(['tagged_tag' => '100', 'tagged_taglevel' => '2', 'untagged_macaddress' => '0:2 11:22:33:44:55:66', 'untagged_macaddress_match' => 'any']);
pcapCheck($got === '(((ether[0:2] == 0x0002 or ether[6:2] == 0x0002) or (ether host 11:22:33:44:55:66))) or (vlan and vlan and (((ether[18:2] & 0x0fff == 100))))', $got);
$got = $expression(['tagged_ethertype' => '0x0800 8847', 'untagged_section_match' => 'none']);
pcapCheck($got === 'vlan and (((ether proto 0x0800) or (ether proto 0x8847)))', $got);
pcapCheck(str_contains($expression(['untagged_protocol_match' => 'ping', 'tagged_section_match' => 'none']), 'icmp6[icmp6type] == icmp6-echo'), 'Ping preset.');

// Nothing typed reaches the expression unchecked.
foreach (['untagged_ipaddress' => ['1.2.3.4;reboot', 'example.org', '10.0.0.0/33', '10.0.0.1)or(1'], 'untagged_port' => ['0', '65536', '80)or(port', '-i'],
	'untagged_protocol' => ['256', '$(id)', 'nosuch', 'tcp\\'], 'untagged_macaddress' => ['zz', '1:2:3', '11:22:33:44:55:66:77'],
	'untagged_ethertype' => ['8100', '0x10000', 'vlan', '5'], 'tagged_tag' => ['4096', '1 or']] as $field => $bad) {
	foreach ($bad as $value) pcapRefused(static fn() => $expression([$field => $value]), $field);
}
pcapRefused(static fn() => $expression(['tagged_taglevel' => '10']), 'tagged_taglevel');
pcapRefused(static fn() => $expression(['untagged_port_match' => 'xor', 'untagged_port' => '1']), 'untagged_port_match');
pcapCheck(!CaptureFilter::vlanSupported('lo0') && !CaptureFilter::vlanSupported('ovpns1') && CaptureFilter::vlanSupported('igb0.20'), 'VLAN support.');

// The argument vector: no shell, only a listed interface, one expression argument.
$directory = sys_get_temp_dir() . '/fs-capture-' . bin2hex(random_bytes(6));
$store = new CaptureStore($directory, requirePrivate: false);
$document = ConfigurationDocument::parse('<freesense format="2.0"><system/><interfaces><wan><enable/><if>em0</if><ipaddr>dhcp</ipaddr></wan>'
	. '<lan><enable/><if>em1</if><descr>LAN</descr><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan></interfaces></freesense>');
$capture = new PacketCapture($store, $filter, devices: static fn(): array => ['lo0', 'em2', 'em1', 'pflog0', 'pfsync0', 'em0'], run: static fn(array $argv): int => 0);
pcapCheck($capture->interfaces($document) === ['em0' => 'WAN (em0)', 'em1' => 'LAN (em1)', 'lo0' => 'Localhost (lo0)', 'em2' => 'unassigned (em2)'],
	json_encode($capture->interfaces($document)));
$values = ['interface' => 'em1', 'untagged_port' => '53', 'tagged_section_match' => 'none', 'promiscuous' => false, 'count' => 5, 'length' => 96] + PacketCaptureForm::defaults();
$plan = $capture->plan($document, $values);
pcapCheck($plan['argv'] === ['/usr/sbin/tcpdump', '-n', '-i', 'em1', '-p', '-c', '5', '-s', '96', '-U', '--immediate-mode', '-Z', 'nobody', '-w', '-',
	'(((port 53))) and (not vlan)'], json_encode($plan['argv']));
pcapCheck($plan['capture']['maxSeconds'] === 600 && $plan['capture']['maxBytes'] === 64 * 1048576, 'Bounded by default.');
foreach (['pflog0', 'em9', 'em1 -w /etc/passwd', '-r', ''] as $interface) {
	pcapRefused(static fn() => $capture->plan($document, ['interface' => $interface] + $values), 'interface');
}
pcapRefused(static fn() => $capture->plan($document, ['duration' => 0] + $values), 'duration');
pcapRefused(static fn() => $capture->plan($document, ['size' => 65] + $values), 'size');
$refusing = new PacketCapture($store, $filter, devices: static fn(): array => ['em1'], run: static fn(array $argv): int => 1);
pcapRefused(static fn() => $refusing->start($document, $values), 'interface');
pcapCheck(ApiPermission::RunPacketCapture->value === 'diagnostics.packet-capture:write', 'Operations need the write grant.');
foreach (PacketCaptureForm::cases() as $form) {
	pcapCheck($form->permission() === ApiPermission::RunPacketCapture, 'Every command needs it.');
	$form->schema($document, $capture);
}

// Records are cut on their boundaries.
$header = pack('VvvVVVV', 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1);
$record = static fn(string $data): string => pack('VVVV', 1, 0, strlen($data), strlen($data)) . $data;
$stream = new PcapStream();
$bytes = $header . $record('abc') . $record(str_repeat('x', 100));
$records = [];
foreach (str_split($bytes, 7) as $chunk) array_push($records, ...$stream->push($chunk));
pcapCheck($stream->header === $header && $records === [$record('abc'), $record(str_repeat('x', 100))], 'Chunked stream.');

// The worker keeps whole records and stops at the size limit.
$source = $directory . '-source.pcap';
file_put_contents($source, $header . str_repeat($record(str_repeat('p', 100)), 50));
$run = static function (array $limits) use ($store, $source): array {
	$store->prepare();
	$store->write('request.json', ['argv' => [PHP_BINARY, '-r', 'readfile($argv[1]);', '--', $source],
		'capture' => $limits + ['interface' => 'em1', 'count' => 0, 'maxSeconds' => 30, 'maxBytes' => 1048576]]);
	(new CaptureRunner($store))->run();
	return (new PacketCapture($store))->status();
};
$status = $run([]);
pcapCheck(!$status['running'] && $status['last']['packets'] === 50 && $status['last']['reason'] === 'ended' && $status['last']['available'], json_encode($status));
pcapCheck($status['last']['size'] === filesize($source) && preg_match('/\Apacketcapture-em1-[0-9]{14}\.pcap\z/', $status['last']['filename']) === 1, 'Complete file.');
$status = $run(['maxBytes' => 24 + 3 * 116 + 5]);
pcapCheck($status['last']['reason'] === 'size' && $status['last']['packets'] === 3 && $status['last']['size'] === 24 + 3 * 116, json_encode($status));
$decoded = [];
$viewer = new PacketCapture($store, decode: static function (array $argv, int $limit) use (&$decoded): array {
	$decoded = $argv;
	return ["line\x1b[31m\n", false];
});
$view = $viewer->view('full', 'vxlan', false);
pcapCheck($view['output'] === "line.[31m\n", 'Control bytes are neutralized.');
pcapCheck(array_slice($decoded, 4, -2) === ['/usr/sbin/tcpdump', '-n', '-vv', '-e', '-T', 'vxlan', '-Z', 'nobody'], json_encode($decoded));
pcapRefused(static fn() => $viewer->view('normal', 'x; id', false), 'viewtype');
[$handle, $size] = $viewer->download();
fclose($handle);
pcapCheck($size === $status['last']['size'], 'Download is the capture.');
$viewer->clear();
pcapCheck($viewer->status()['last'] === null && $viewer->download() === null && !is_file($store->path(CaptureStore::CAPTURE)), 'Clear removes it.');

// Through the router: a read-only key sees the state but never the captured packets.
$config = $directory . '-config';
mkdir($config, 0700);
$configStore = new \FreeSense\Config\ConfigurationStore($config);
$secret = str_repeat('P', 43);
$router = new \FreeSense\Http\ManagementRouter(dirname(__DIR__) . '/src/usr/local', $config, '', '', 0);
$get = static function (string $scope, string $uri) use ($configStore, $router, $secret): int {
	$configStore->save('<freesense format="2.0"><system><user><name>tester</name><priv>page-system-restapi-keys</priv>'
		. '<priv>page-diagnostics-packetcapture</priv></user></system><restapi><enable/><apitoken><username>tester</username><id>000000000001</id>'
		. '<scopes>' . $scope . '</scopes><hash>' . hash('sha256', $secret) . '</hash></apitoken></restapi></freesense>');
	return $router->dispatch(['HTTP_HOST' => '127.0.0.1:8080', 'SERVER_PORT' => 8080, 'REMOTE_ADDR' => '127.0.0.1', 'REQUEST_METHOD' => 'GET',
		'REQUEST_URI' => $uri, 'HTTP_AUTHORIZATION' => 'Bearer fsk_000000000001_' . $secret])->packet()['status'];
};
$read = 'diagnostics.packet-capture:read';
$write = 'diagnostics.packet-capture:write';
pcapCheck($get($read, '/api/v1/diagnostics/packet-capture') === 200, 'The state is readable.');
foreach (['/output?viewdetail=full&viewtype=default&lookup=0', '/download?filename=x.pcap'] as $sub) {
	pcapCheck($get($read, '/api/v1/diagnostics/packet-capture' . $sub) === 403, "A read key may not use $sub");
}
pcapCheck($get($write, '/api/v1/diagnostics/packet-capture/output') === 200, 'The write grant views.');
pcapCheck($get($write, '/api/v1/diagnostics/packet-capture/download?filename=x.pcap') === 404, 'There is nothing to download.');
pcapCheck($get($write, '/api/v1/diagnostics/packet-capture/output?viewtype=x') === 400, 'An unknown view type is refused.');
pcapCheck($get('status.services:read', '/api/v1/diagnostics/packet-capture') === 403, 'Another scope reads nothing.');
foreach (glob($config . '/{,.}*', GLOB_BRACE) ?: [] as $file) if (is_file($file)) unlink($file);

foreach (glob($directory . '/*') ?: [] as $file) unlink($file);
rmdir($directory);
unlink($source);
echo "Packet capture filters, argument vector, bounded worker, view, download and cleanup passed.\n";
