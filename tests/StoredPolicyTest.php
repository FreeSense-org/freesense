<?php
declare(strict_types=1);

/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Exercise saved firewall edits against the real configuration lock and XML format. */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\PolicyPreview;
use FreeSense\Firewall\Activation\StoredPolicy;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkStored(bool $result, string $message): void {
	if (!$result) {
		throw new RuntimeException($message);
	}
}

function rejectStored(callable $operation, string $expected = ''): void {
	try {
		$operation();
	} catch (InvalidArgumentException $error) {
		checkStored(str_contains($error->getMessage(), $expected), 'Unexpected policy validation error.');
		return;
	}
	throw new RuntimeException('An invalid firewall policy was accepted.');
}

$allow = ['enabled' => true, 'action' => 'pass', 'source' => '192.0.2.0/24', 'destination' => 'any'];
$block = ['enabled' => false, 'action' => 'block', 'source' => 'any', 'destination' => '198.51.100.17'];
if (($argv[1] ?? '') === '--writer') {
	$policy = new StoredPolicy(new ConfigurationStore($argv[2]));
	echo "ready\n";
	fflush(STDOUT);
	try {
		$policy->replace($argv[3], [$argv[4] === 'allow' ? $allow : $block]);
		exit(0);
	} catch (DomainException) {
		exit(3);
	}
}

$directory = sys_get_temp_dir() . '/freesense-stored-policy-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$store->initialize();
	$policy = new StoredPolicy($store);
	$empty = $policy->read();
	checkStored(preg_match('/\A[a-f0-9]{64}\z/', $empty['revision']) === 1 && $empty['rules'] === [],
		'An unconfigured firewall must have an empty versioned policy.');
	checkStored($policy->replace($empty['revision'], []) === $empty && $store->read() === ConfigurationStore::INITIAL_XML,
		'An unchanged empty policy must preserve the original file.');

	$other = '<system><hostname>fw</hostname><![CDATA[a&b]]></system><!--outside firewall-->';
	$store->save('<freesense format="2.0"><interfaces/>' . $other . '</freesense>');
	$added = $policy->replace($empty['revision'], [$allow, $block]);
	[$one, $two] = $added['rules'];
	checkStored($added === $policy->read() && $added['revision'] !== $empty['revision'], 'Saved snapshot must round trip.');
	checkStored(preg_match('/\A[a-f0-9]{32}\z/', $one['id']) === 1 && $one['id'] !== $two['id'],
		'New rules must receive distinct IDs.');
	checkStored(str_contains($store->read(), $other), 'Unrelated committed XML changed.');
	checkStored(StoredPolicy::enabledRules($added['rules']) === [['action' => 'pass', 'source' => '192.0.2.0/24', 'destination' => 'any']],
		'Disabled policy was lost from storage or included in the candidate.');
	$format = str_replace(' enabled="true" action="pass"', ' action="pass" enabled="true"', $store->read());
	$format = str_replace('<firewall>', "<firewall>\n\t", $format);
	$store->save($format);
	$history = $store->recentBackups();
	checkStored($added === $policy->replace($added['revision'], [$one, $two]) && $store->read() === $format
		&& $store->recentBackups() === $history, 'Attribute order or indentation affected the revision or no-op save.');
	try {
		$policy->replace($empty['revision'], []);
		throw new RuntimeException('A stale revision overwrote a newer policy.');
	} catch (DomainException) {
		checkStored($store->read() === $format && $store->recentBackups() === $history, 'Stale edit changed state.');
	}

	foreach ([
		[[$one, $one], 'repeats'], [[array_replace($one, ['id' => str_repeat('a', 32)])], 'id'],
		[[array_replace($one, ['id' => null])], 'id'], [[$allow + ['port' => 22]], 'Rule 1'],
		[[array_replace($allow, ['enabled' => 1])], 'enabled'], [[array_diff_key($allow, ['enabled' => true])], 'enabled'],
		[[$one, array_replace($block, ['destination' => '192.0.2.14/24'])], 'Rule 2 destination'],
		[[array_replace($block, ['source' => '2001:db8::1'])], 'source'], [[null], 'Rule 1'],
		[[3 => $allow], 'ordered'], [array_fill(0, PolicyPreview::MAX_RULES + 1, $allow), (string)PolicyPreview::MAX_RULES],
	] as [$invalid, $field]) {
		rejectStored(fn () => $policy->replace($added['revision'], $invalid), $field);
	}
	rejectStored(fn () => $policy->replace(str_repeat('Z', 64), []), 'revision');
	checkStored($store->read() === $format && $store->recentBackups() === $history, 'Refused input changed state.');
	$enabled = array_replace($two, ['enabled' => true, 'destination' => '203.0.113.2']);
	$moved = $policy->replace($added['revision'], [$enabled, $one]);
	checkStored($moved['rules'] === [$enabled, $one] && $moved['revision'] !== $added['revision']
		&& StoredPolicy::enabledRules($moved['rules'])[0]['destination'] === '203.0.113.2',
		'An edit or reorder changed identities, enabled state or candidate ordering.');
	$deleted = $policy->replace($moved['revision'], [$one]);
	rejectStored(fn () => $policy->replace($deleted['revision'], [$two]), 'id');
	$store->restore($format);
	checkStored($policy->read() === $added, 'Restoring the previous configuration lost its saved policy.');

	$id = str_repeat('1', 32);
	$element = '<rule enabled="false" id="' . $id . '" source="any" destination="any" action="block"/>';
	foreach ([
		'<firewall/><firewall/>', '<firewall mode="extra"/>', '<firewall xmlns="urn:x"/>',
		'<firewall>ignored</firewall>', '<firewall><group/></firewall>',
		'<firewall>' . $element . $element . '</firewall>',
		'<firewall>' . str_replace('id="' . $id . '"', '', $element) . '</firewall>',
		'<firewall>' . str_replace('enabled="false"', 'enabled="0"', $element) . '</firewall>',
		'<firewall>' . str_replace('action="block"', 'action="unknown"', $element) . '</firewall>',
		'<firewall>' . str_replace('/>', '><extra/></rule>', $element) . '</firewall>',
		'<firewall>' . str_replace('source="any"', 'xmlns:f="urn:x" f:source="any"', $element) . '</firewall>',
	] as $badSection) {
		$badXml = '<freesense format="2.0"><interfaces/>' . $badSection . '</freesense>';
		rejectStored(fn () => StoredPolicy::fromDocument(ConfigurationDocument::parse($badXml)));
	}
	$store->save($badXml);
	rejectStored(fn () => $policy->replace($empty['revision'], []));
	checkStored($store->read() === $badXml, 'An edit discarded an unsupported stored firewall section.');
	$store->restore($format);
	$full = $policy->replace($added['revision'], array_fill(0, PolicyPreview::MAX_RULES, $block));
	checkStored(count($policy->read()['rules']) === PolicyPreview::MAX_RULES
		&& count(array_unique(array_column($full['rules'], 'id'))) === PolicyPreview::MAX_RULES, 'Full policy lost rules or identities.');

	// Both client processes have the same revision before either can acquire the real writer lock.
	$lock = fopen($directory . '/config.lock', 'r+');
	flock($lock, LOCK_EX);
	$workers = [];
	try {
		foreach (['allow', 'block'] as $choice) {
			$worker = proc_open([PHP_BINARY, __FILE__, '--writer', $directory, $full['revision'], $choice],
				[1 => ['pipe', 'w']], $pipes);
			checkStored(is_resource($worker) && fgets($pipes[1]) === "ready\n", 'Concurrent writer failed to start.');
			fclose($pipes[1]);
			$workers[] = $worker;
		}
	} finally {
		flock($lock, LOCK_UN);
		fclose($lock);
	}
	$codes = array_map(proc_close(...), $workers);
	sort($codes);
	checkStored($codes === [0, 3] && count($policy->read()['rules']) === 1 && str_contains($store->read(), $other),
		'Concurrent clients must produce exactly one commit and one conflict.');
	echo "StoredPolicyTest OK\n";
} finally {
	foreach (array_diff(scandir($directory), ['.', '..']) as $name) {
		unlink($directory . '/' . $name);
	}
	rmdir($directory);
}
