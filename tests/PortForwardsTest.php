<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Exercise the port-forward draft and the actual CLI with isolated configurations. */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Nat\PortForward;
use FreeSense\Firewall\Nat\PortForwards;
use FreeSense\Firewall\Aliases\PortRange;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkForward(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

function rejectForward(callable $op, string $field = ''): void {
	try {
		$op();
	} catch (InvalidArgumentException $error) {
		checkForward($field === '' || ($error instanceof InvalidField && $error->field === $field),
			'Unexpected validation field for ' . $error->getMessage());
		return;
	}
	throw new RuntimeException('Invalid port forward accepted.');
}

function forwardCommand(string $directory, array $args, string $input = ''): array {
	$stdin = tmpfile();
	fwrite($stdin, $input);
	rewind($stdin);
	$process = proc_open([PHP_BINARY, dirname(__DIR__) . '/src/usr/local/sbin/freesense-forward', ...$args],
		[0 => $stdin, 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes,
		env_vars: ['FREESENSE_CONFIG_DIR' => $directory] + getenv());
	fclose($stdin);
	return [$process, $pipes];
}

function forwardResult(array $command): array {
	[$process, $pipes] = $command;
	$output = stream_get_contents($pipes[1]);
	$error = stream_get_contents($pipes[2]);
	fclose($pipes[1]);
	fclose($pipes[2]);
	$status = proc_close($process);
	checkForward($status === 0 ? $error === '' : ($error !== '' && $output === ''), 'Unexpected command output: ' . $error);
	return [$status, $status === 0 ? json_decode($output, true, flags: JSON_THROW_ON_ERROR) : $error];
}

$lan = '<lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>';
$wan = '<wan><if>em0</if><enable/><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet><upstream4>198.51.100.254</upstream4></wan>';
$xml = '<freesense format="2.0"><interfaces>' . $lan . $wan . '</interfaces><other keep="yes"/></freesense>';
$doc = ConfigurationDocument::parse($xml);
$row = ['id' => str_repeat('1', 32), 'enabled' => true, 'protocol' => 'tcp/udp', 'public_port' => 21440,
	'public_port_end' => 21442, 'target' => '192.0.2.2', 'target_port' => 31440];
$revision = PortForwards::draft($doc)['revision'];
foreach (['<interfaces/>', '<interfaces><wan><enable/><if>em0</if><ipaddr>dhcp</ipaddr></wan></interfaces>'] as $empty) {
	$fresh = ConfigurationDocument::parse('<freesense format="2.0">' . $empty . '</freesense>');
	checkForward(PortForwards::draft($fresh)['forwards'] === [] && PortForwards::active($fresh) === null, 'Fresh system required static addressing.');
}
foreach ([
	['id', str_repeat('A', 32)], ['enabled', 1], ['protocol', 'icmp'], ['target', '::1'], ['target', '127.0.0.1'],
	['public_port', '12'], ['public_port', 0], ['public_port_end', null], ['public_port_end', 21439], ['public_port_end', 65536],
	['target_port', 65534], ['target_port', 80.0], ['target', '192.0.2.1'], ['target', '192.0.2.0'],
	['target', '192.0.2.255'], ['target', '198.51.100.4'], ['target', '192.0.2.2/32'],
] as [$field, $value]) {
	rejectForward(fn () => PortForwards::replace($doc, $revision, [array_replace($row, [$field => $value])]), $field);
}
foreach (array_diff(array_keys($row), ['public_port_end']) as $field) {
	$missing = $row;
	unset($missing[$field]);
	rejectForward(fn () => PortForwards::replace($doc, $revision, [$missing]), $field);
}
rejectForward(fn () => PortForwards::replace($doc, $revision, [$row + ['unexpected' => true]]), 'forwards');
rejectForward(fn () => PortForwards::replace($doc, $revision, [$row, $row]), 'id');
rejectForward(fn () => PortForwards::replace($doc, $revision, [false]), 'forwards');
rejectForward(fn () => PortForwards::replace($doc, $revision, [1 => $row]), 'forwards');
$another = array_replace($row, ['id' => str_repeat('2', 32), 'protocol' => 'udp', 'public_port' => 21442]);
foreach (['tcp', 'udp', 'tcp/udp'] as $protocol) {
	foreach ([false, true] as $enabled) {
		rejectForward(fn () => PortForwards::replace($doc, $revision, [$row, array_replace($another, ['protocol' => $protocol, 'enabled' => $enabled])]), 'public_port');
	}
}
$tcp = array_replace($row, ['protocol' => 'tcp']);
$both = PortForwards::replace($doc, $revision, [$tcp, $another]);
checkForward($both['forwards'][1] === array_diff_key($another, ['public_port_end' => true]), 'Equal public ports did not normalize.');
$reordered = PortForwards::replace($doc, $both['revision'], array_reverse($both['forwards']));
checkForward($reordered['revision'] !== $both['revision'] && $reordered['forwards'][0]['id'] === $another['id'], 'Order was lost.');
$value = PortForward::fromFields($row);
checkForward($value->protocols() === ['tcp', 'udp'] && $value->fields() === $row && $value->targetEnd() === 31442, 'Shifted range or protocol mismatch.');
checkForward(PortRange::renderBounds(1, 1) === ' port 1' && PortRange::renderBounds(2, 65535) === ' port 2:65535', 'Incorrect PF range formatting.');
$max = array_replace($row, ['target_port' => 65533]);
checkForward(PortForward::fromFields($max)->targetEnd() === 65535, 'Maximum translation rejected.');
$rows = [];
for ($i = 1; $i <= PortForwards::MAX_FORWARDS; ++$i) {
	$rows[] = array_replace($row, ['id' => sprintf('%032x', $i), 'public_port' => $i, 'public_port_end' => $i]);
}
checkForward(count(PortForwards::validateRows($rows, '192.0.2.1/24')) === PortForwards::MAX_FORWARDS, 'Exact catalog bound rejected.');
rejectForward(fn () => PortForwards::validateRows([...$rows, $row], '192.0.2.1/24'), 'forwards');
checkForward(PortForwards::validateRows([$row], '192.0.2.3/31') === [$row], 'Point-to-point LAN peer rejected.');
rejectForward(fn () => PortForwards::validateRows([$row], '192.0.2.3/32'), 'target');

$saved = $doc->saveXML();
foreach (['<port_forwards/><port_forwards/>', '<n:port_forwards xmlns:n="urn:test"/>', '<port_forwards special="yes"/>',
	'<port_forwards><rule/></port_forwards>', '<port_forwards><forward><id>x</id><id>y</id></forward></port_forwards>'] as $malformed) {
	$bad = ConfigurationDocument::parse(str_replace('</freesense>', $malformed . '</freesense>', $xml));
	rejectForward(fn () => PortForwards::draft($bad));
}
foreach (['<enabled>true</enabled>' => '<enabled>TRUE</enabled>', '<public_port>21440</public_port>' => '<public_port>021440</public_port>',
	'<target>192.0.2.2</target>' => '<target><address>192.0.2.2</address></target>'] as $key => $value) {
	$bad = ConfigurationDocument::parse(str_replace($key, $value, $saved));
	rejectForward(fn () => PortForwards::active($bad));
}
foreach (['198.51.100.254' => '198.51.100.253', '<if>em1</if>' => '<if>igb1</if>', '192.0.2.1' => '192.0.3.1'] as $key => $replacement) {
	$changed = ConfigurationDocument::parse(str_replace($key, $replacement, $saved));
	try {
		PortForwards::replace($changed, $reordered['revision'], []);
		throw new RuntimeException('Binding change did not cause a revision conflict.');
	} catch (DomainException) {}
}
$readdress = ConfigurationDocument::parse(str_replace('192.0.2.1', '192.0.3.1', $saved));
rejectForward(fn () => PortForwards::active($readdress), 'target');
$oldRows = PortForwards::draft($readdress);
PortForwards::replace($readdress, $oldRows['revision'], array_map(fn (array $r): array => array_replace($r, ['enabled' => false]), $oldRows['forwards']));
checkForward(PortForwards::active($readdress) === null, 'Cannot disable a stale target after readdressing.');
$unmanaged = ConfigurationDocument::parse(str_replace('<upstream4>198.51.100.254</upstream4>', '', $saved));
$expected = ['lan_device' => 'em1', 'lan_cidr' => '192.0.2.1/24', 'wan_device' => 'em0', 'wan_cidr' => '198.51.100.1/24', 'entries' => $reordered['forwards']];
checkForward(PortForwards::active($doc) === $expected && PortForwards::active($unmanaged) === $expected, 'Static binding projection mismatch.');
$overlap = ConfigurationDocument::parse(str_replace('198.51.100.1', '192.0.2.90', $unmanaged->saveXML()));
rejectForward(fn () => PortForwards::active($overlap));
$unrelated = ConfigurationDocument::parse(str_replace('<other keep="yes"/>', '<nat><outbound><mode>automatic</mode></outbound></nat>', $saved));
checkForward(PortForwards::draft($unrelated) === $reordered, 'Outbound NAT invalidated this independent draft.');

$directory = sys_get_temp_dir() . '/freesense-forwards-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$store->save($xml);
	[$status, $draft] = forwardResult(forwardCommand($directory, ['list']));
	checkForward($status === 0 && $draft === ['revision' => $revision, 'forwards' => []], 'CLI list failed.');
	$json = json_encode([$row], JSON_THROW_ON_ERROR);
	// Two independent processes race to write the same revision under the real file lock.
	$writers = [forwardCommand($directory, ['replace', $revision], $json), forwardCommand($directory, ['replace', $revision], $json)];
	$results = array_map(forwardResult(...), $writers);
	usort($results, static fn (array $a, array $b): int => $a[0] <=> $b[0]);
	[$ok, $stored] = $results[0];
	checkForward($ok === 0 && $stored['forwards'] === [$row] && $results[1][0] === 75, 'Concurrent CLI writes were not serialized.');
	$before = $store->read();
	checkForward(str_contains($before, '<other keep="yes"/>') && forwardResult(forwardCommand($directory, ['list'])) === [0, $stored], 'CLI write lost configuration.');
	checkForward(forwardResult(forwardCommand($directory, ['replace', $stored['revision']], $json)) === [0, $stored], 'No-op CLI failed.');
	foreach (['[{}]', '[[]]', 'null', '{"0":{}}', '[', str_replace('"enabled":true', '"enabled":true,"enabled":false', $json),
		$json . str_repeat(' ', 65537 - strlen($json))] as $bad) {
		checkForward(forwardResult(forwardCommand($directory, ['replace', $stored['revision']], $bad))[0] === 1, 'Invalid CLI input accepted.');
	}
	checkForward($store->read() === $before && forwardResult(forwardCommand($directory, ['remove']))[0] === 64, 'Refusal altered the saved configuration.');
	[$ok, $empty] = forwardResult(forwardCommand($directory, ['replace', $stored['revision']], '[]' . str_repeat(' ', 65534)));
	checkForward($ok === 0 && $empty['forwards'] === [] && PortForwards::active($store->document()) === null, 'CLI removal at exact input byte limit failed.');
} finally {
	foreach (glob($directory . '/*') as $file) {
		unlink($file);
	}
	rmdir($directory);
}
echo "Port-forward catalog, typed port ranges, static bindings, inclusive overlaps, ordered drafts, stale and concurrent real CLI writers passed.\n";
