<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Aliases\AddressAliases;
use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\Aliases\AliasGraph;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkAlias(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

function rejectAlias(callable $attempt, string $reason = '', ?string $field = null): void {
	try {
		$attempt();
	} catch (InvalidArgumentException $error) {
		checkAlias(str_contains($error->getMessage(), $reason), 'Unexpected reason: ' . $error->getMessage());
		checkAlias($field === null || ($error instanceof InvalidField && $error->field === $field), 'Wrong alias field.');
		return;
	}
	throw new RuntimeException('Unexpectedly accepted invalid alias input.');
}

function aliasXml(array $catalog): string {
	$xml = '<aliases>';
	foreach ($catalog as $name => $members) {
		$xml .= '<alias><name>' . $name . '</name>';
		foreach ($members as $member) {
			$xml .= '<member>' . $member . '</member>';
		}
		$xml .= '</alias>';
	}
	return $xml . '</aliases>';
}

function aliasDoc(string $xml): DOMDocument {
	return ConfigurationDocument::parse('<freesense format="2.0"><interfaces/>' . $xml . '</freesense>');
}

function aliasCommand(string $directory, array $args, string $input = '', int $code = 0, string $reason = ''): array {
	$process = proc_open([PHP_BINARY, dirname(__DIR__) . '/src/usr/local/sbin/freesense-alias', ...$args],
		[0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes,
		env_vars: ['FREESENSE_CONFIG_DIR' => $directory] + getenv());
	fwrite($pipes[0], $input);
	fclose($pipes[0]);
	$output = stream_get_contents($pipes[1]);
	$error = stream_get_contents($pipes[2]);
	fclose($pipes[1]);
	fclose($pipes[2]);
	checkAlias(proc_close($process) === $code, 'Unexpected alias command status: ' . $error);
	if ($code !== 0) {
		checkAlias($output === '' && $error !== '' && str_contains($error, $reason), 'Unexpected refusal: ' . $error);
		return [];
	}
	checkAlias($error === '', 'Unexpected alias command stderr: ' . $error);
	return json_decode($output, true, flags: JSON_THROW_ON_ERROR);
}

$empty = aliasDoc('');
$revision = AliasCatalog::Addresses->draft($empty)['revision'];
foreach (['12_3', 'Lab_Address', 'a', str_repeat('L', 31)] as $name) {
	checkAlias(AddressAliases::validName($name), 'Valid alias name rejected.');
}
foreach (['', '@x', '123', '___', 'has space', 'port', 'PASS', 'a.b', str_repeat('L', 32)] as $name) {
	checkAlias(!AddressAliases::validName($name), 'Unsuitable alias name accepted.');
}
foreach (['SSH', 'udp', 'domain', 'TCP'] as $reserved) {
	$name = strtolower($reserved);
	// Minimal portable containers may ship neither database. The appliance must exercise all four reservations.
	if (PHP_OS_FAMILY === 'FreeBSD' || getprotobyname($name) !== false || getservbyname($name, 'tcp') !== false
		|| getservbyname($name, 'udp') !== false) {
		rejectAlias(fn () => AliasCatalog::Addresses->put($empty, $revision, $reserved, ['192.0.2.1']), 'native', 'name');
	}
}
foreach (['192.0.2.1/32' => '192.0.2.1', '192.0.2.0/25' => '192.0.2.0/25',
	'2001:0DB8:0:0:0:0:0:1/128' => '2001:db8::1', '2001:0DB8::/33' => '2001:db8::/33',
	'::/0' => '::/0', '0.0.0.0/0' => '0.0.0.0/0'] as $input => $normalized) {
	checkAlias(AddressAliases::validMember($input) && AddressAliases::canonicalLiteral($input) === $normalized,
		'Incorrect canonical literal: ' . $input);
}
foreach (['any', 'www..invalid', '192.0.2.1/24', '2001:db8::1/64', '2001:db8:8000::/32',
	'192.0.2.0/024', 'fe80::1%em0', '@', '@pass', ' @Lab', '192.0.2.2 ' ] as $bad) {
	checkAlias(!AddressAliases::validMember($bad) && AddressAliases::canonicalLiteral($bad) === null, 'Unsuitable member accepted.');
}
foreach ([[], [123], ['foo' => '192.0.2.1'], ['192.0.2.1/32', '192.0.2.1'], array_fill(0, 129, '192.0.2.1')] as $bad) {
	rejectAlias(fn () => AliasCatalog::Addresses->put($empty, $revision, 'LabOne', $bad), field: 'members');
}
rejectAlias(fn () => AliasCatalog::Addresses->put($empty, $revision, 'LabOne', ['@Missing']), 'Missing', 'members');
rejectAlias(fn () => AliasCatalog::Addresses->put($empty, $revision, 'LabOne', ['@LabOne']), 'cycle', 'members');
foreach (['<aliases/><aliases/>', '<aliases source="foreign"/>', '<x:aliases xmlns:x="urn:example"/>',
	'<aliases><alias><name>Lab</name><address>example.invalid</address></alias></aliases>',
	'<aliases><alias><name>Lab</name><name>Other</name><member>192.0.2.1</member></alias></aliases>',
	'<aliases><alias><name>Lab</name><member><name>192.0.2.1</name></member></alias></aliases>',
	aliasXml(['Lab' => ['@TestLab'], 'TestLab' => ['@Lab']]), aliasXml(['Lab' => ['@Absent']]),
	aliasXml(['Lab' => ['192.0.2.1'], 'LAB' => ['192.0.2.2']])] as $bad) {
	$malformed = aliasDoc($bad);
	$before = $malformed->saveXML();
	rejectAlias(fn () => AliasCatalog::Addresses->draft($malformed));
	rejectAlias(fn () => AliasCatalog::Addresses->put($malformed, $revision, 'NewLab', ['192.0.2.3']));
	checkAlias($malformed->saveXML() === $before, 'Malformed configuration mutated.');
}

$catalog = ['ZLab' => ['@LeafLab', '@MidLab', '192.0.2.1/32'], 'MidLab' => ['@LeafLab'],
	'LeafLab' => ['2001:0DB8::/32', '192.0.2.1'], 'UnusedLab' => ['198.51.100.1']];
$doc = aliasDoc(aliasXml($catalog));
$draft = AliasCatalog::Addresses->draft($doc);
checkAlias(array_column($draft['aliases'], 'name') === ['LeafLab', 'MidLab', 'UnusedLab', 'ZLab'], 'Draft order changed.');
checkAlias($draft['aliases'][0]['members'] === ['2001:db8::/32', '192.0.2.1'], 'Saved member order changed.');
$selectors = [['source' => '@ZLab', 'destination' => '@MidLab'], ['source' => '@ZLab', 'destination' => 'any']];
$members = ['192.0.2.1', '2001:db8::/32'];
checkAlias(AliasCatalog::Addresses->forRules($doc, $selectors) === ['MidLab' => $members, 'ZLab' => $members], 'Transitive lookup mismatch.');
checkAlias(AliasCatalog::Addresses->forRules($doc, []) === [], 'Unreferenced catalog leaked into the policy.');
rejectAlias(fn () => AliasCatalog::Addresses->forRules($doc, [['source' => '@zlab', 'destination' => 'any']]), 'missing alias zlab');
rejectAlias(fn () => AliasCatalog::Addresses->put($doc, $draft['revision'], 'zlab', ['192.0.2.4']), 'collision', 'name');
rejectAlias(fn () => AliasCatalog::Addresses->put($doc, $draft['revision'], 'LeafLab', ['@ZLab']), 'cycle', 'members');
rejectAlias(fn () => AliasCatalog::Addresses->remove($doc, $draft['revision'], 'LeafLab'), 'references', 'name');

$large = $rules = [];
for ($group = 0; $group < 5; ++$group) {
	$name = 'BucketLab' . $group;
	for ($host = 0; $host < AddressAliases::MAX_MEMBERS; ++$host) {
		$large[$name][] = "10.$group." . intdiv($host, 250) . '.' . ($host % 250 + 1);
	}
	$rules[] = ['source' => '@' . $name, 'destination' => 'any'];
}
$large['AllBucketsLab'] = array_map(fn (array $rule): string => $rule['source'], $rules);
$doc = aliasDoc(aliasXml($large));
$tables = AliasCatalog::Addresses->forRules($doc, array_slice($rules, 0, 4));
checkAlias(array_sum(array_map(count(...), $tables)) === AliasGraph::MAX_RESOLVED_MEMBERS, 'The exact resolved membership limit failed.');
rejectAlias(fn () => AliasCatalog::Addresses->forRules($doc, $rules), 'total resolved');
rejectAlias(fn () => AliasCatalog::Addresses->forRules($doc, [['source' => 'any', 'destination' => '@AllBucketsLab']]), 'membership limit');
$rules[4]['enabled'] = false;
AliasCatalog::Addresses->validateRules($doc, $rules);
$rules[4]['enabled'] = true;
rejectAlias(fn () => AliasCatalog::Addresses->validateRules($doc, $rules), 'total resolved');
$rules[4] = ['enabled' => false, 'source' => '@MissingLab', 'destination' => 'any'];
rejectAlias(fn () => AliasCatalog::Addresses->validateRules($doc, $rules), 'missing alias MissingLab');
$full = [];
for ($index = 1; $index <= AddressAliases::MAX_ALIASES; ++$index) {
	$full['AddressLab' . $index] = ['198.51.100.1'];
}
$doc = aliasDoc(aliasXml($full));
$fullRevision = AliasCatalog::Addresses->draft($doc)['revision'];
rejectAlias(fn () => AliasCatalog::Addresses->put($doc, $fullRevision, 'ExtraLab', ['192.0.2.1']), 'capacity');
rejectAlias(fn () => AliasCatalog::Addresses->draft(aliasDoc(aliasXml($full + ['ExtraLab' => ['192.0.2.2']]))), 'excessive');

$directory = sys_get_temp_dir() . '/freesense-alias-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$xml = '<freesense format="2.0"><interfaces/><other keep="yes">untouched</other></freesense>';
	$store->save($xml);
	checkAlias(aliasCommand($directory, ['list']) === ['revision' => $revision, 'aliases' => []], 'Incorrect initial CLI draft.');
	$first = aliasCommand($directory, ['set', $revision, 'HostLab'], '["2001:0DB8::1/128","192.0.2.1"]');
	$saved = $store->read();
	checkAlias($first['aliases'][0]['members'] === ['2001:db8::1', '192.0.2.1'] && str_contains($saved, '<other keep="yes">untouched</other>'),
		'CLI damaged unrelated configuration or lost saved members.');
	checkAlias(aliasCommand($directory, ['set', $first['revision'], 'HostLab'], '["2001:db8::1","192.0.2.1/32"]') === $first,
		'Equivalent edit changed the revision.');
	aliasCommand($directory, ['set', $revision, 'StaleLab'], '["198.51.100.1"]', 75, 'changed');
	aliasCommand($directory, ['remove', $revision, 'HostLab'], code: 75, reason: 'changed');
	aliasCommand($directory, ['remove', $first['revision'], 'MissingLab'], code: 1, reason: 'does not exist');
	foreach (['null', '{"0":"192.0.2.1"}', '[{}]', '[]', '["198.51.100.1"', '["192.0.2.1"]' . str_repeat(' ', 16384)] as $bad) {
		aliasCommand($directory, ['set', $first['revision'], 'HostLab'], $bad, 1);
	}
	checkAlias($store->read() === $saved, 'A refused or equivalent CLI change wrote config.xml.');
	foreach (['true', 'false'] as $enabled) {
		$rule = '<firewall><rule id="' . str_repeat('1', 32) . '" enabled="' . $enabled
			. '" action="pass" source="any" destination="@HostLab"/></firewall>';
		$withRule = str_replace('</freesense>', $rule . '</freesense>', $saved);
		$store->save($withRule);
		aliasCommand($directory, ['remove', $first['revision'], 'HostLab'], code: 1, reason: 'rule references');
		checkAlias($store->read() === $withRule, 'Removal damaged a rule or alias.');
	}
	$store->save($saved);
	checkAlias(aliasCommand($directory, ['remove', $first['revision'], 'HostLab'])['aliases'] === [], 'Removal failed.');
} finally {
	foreach (glob($directory . '/*') as $file) {
		unlink($file);
	}
	rmdir($directory);
}
echo "Static address aliases, native reserved names, bounded nested resolution, revisions, rule references and real CLI passed.\n";
