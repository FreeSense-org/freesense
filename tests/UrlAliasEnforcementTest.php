<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* A downloaded block list is never silently absent: refused loads retry and are reported, inverted passes stay closed. */

use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Aliases\UrlAliasService;
use FreeSense\Firewall\Aliases\UrlTables;
use FreeSense\Notifications\Notice;
use FreeSense\Notifications\Severity;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/fixtures/TestPacketFilter.php';

function enforceCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

$dir = sys_get_temp_dir() . '/fs-urlenforce-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
mkdir("$dir/lists", 0700);
putenv("FREESENSE_URL_TABLE_DIR=$dir/lists");
try {
	$full = (string)file_get_contents(__DIR__ . '/fixtures/legacy-1.2/firewall-config.xml');
	$alias = static fn(string $name): string => "<alias><name>$name</name><type>urltable</type><url>https://lists.example.org/$name.txt</url></alias>";
	$blockRule = '<rule><type>block</type><interface>wan</interface><source><address>blocklist</address></source><destination><any/></destination><descr>Drop</descr></rule>';
	$invertedRule = '<rule><type>pass</type><interface>lan</interface><source><address>allowlist</address><not/></source><destination><any/></destination><descr>Others</descr></rule>';
	$source = str_replace(['<aliases>', '<filter>'], ['<aliases>' . $alias('blocklist') . $alias('allowlist'), '<filter>' . $blockRule . $invertedRule], $full);

	// A block rule on a list 1.2 never stored is not enforced until it is downloaded: the operator has to accept that.
	$report = ConfigurationImporter12::analyse($source)['report'];
	$said = implode("\n", $report['unsupported']);
	enforceCheck(str_contains($said, '"Drop"') && str_contains($said, 'blocklist') && str_contains($said, 'NOT enforced'),
		"The unenforced block is not an item to accept:\n$said\n" . implode("\n", $report['warnings']));
	$many = implode(' ', array_map(static fn(int $i): string => long2ip(0x0a000000 + $i), range(1, 5001)));
	$oversize = str_replace('<aliases>', "<aliases><alias><name>feeds</name><type>url</type><aliasurl>https://lists.example.org/f.txt</aliasurl><address>$many</address></alias>", $full);
	enforceCheck(str_contains(implode("\n", ConfigurationImporter12::analyse($oversize)['report']['unsupported']), 'feeds'), 'A dropped stored list is reported.');

	$store = new ConfigurationStore($dir);
	$store->save(ConfigurationImporter12::forAppliance($source, true)['xml']);
	$filter = new TestPacketFilter();
	$policy = new PolicyActivation($store, new ActivationJournal($dir), $filter);
	$refuse = [];
	$loads = [];
	$tables = new UrlTables(command: static function (array $argv) use (&$refuse, &$loads): CommandOutput {
		$loads[] = $argv[3];
		return new CommandOutput(in_array($argv[3], $refuse, true) ? 1 : 0, '');
	});
	$bodies = ['https://lists.example.org/blocklist.txt' => null, 'https://lists.example.org/allowlist.txt' => "192.0.2.50\n"];
	$notices = [];
	$service = new UrlAliasService($store, $tables, static function (string $url, string $file, int $limit) use (&$bodies): void {
		if ($bodies[$url] === null) throw new RuntimeException('The server could not be reached.');
		file_put_contents($file, $bodies[$url]);
	}, static fn() => $policy, static function (Notice $notice) use (&$notices): void {
		$notices[] = $notice;
	});
	$critical = static function () use (&$notices): int {
		return count(array_filter($notices, static fn(Notice $n): bool => $n->severity === Severity::Critical && str_contains($n->body, 'blocklist')));
	};
	$allow = '! <' . UrlTables::tableName('allowlist') . '>';
	$compiled = static fn(): string => SavedCandidate::fromDocument($store->document(),
		lookup: static fn(array $names): array => array_fill_keys($names, [4 => ['192.0.2.80'], 6 => []]))->text;
	$policy->apply($policy->status()['configured_sha256']);

	$service->update(now: 1000);
	$service->update(now: 1100);
	enforceCheck($critical() === 2, 'The block rule without a list is announced on every run.');
	enforceCheck(str_contains($compiled(), $allow), 'The downloaded list enables the inverted pass.');
	$bodies['https://lists.example.org/blocklist.txt'] = "203.0.113.1\n";

	// The packet filter refuses both loads: reported, retried although nothing is due, and the inverted pass is held back.
	$refuse = [UrlTables::tableName('blocklist'), UrlTables::tableName('allowlist')];
	$result = $service->update(true, now: 2000);
	enforceCheck(($result['blocklist']['error'] ?? '') !== '' && ($result['allowlist']['error'] ?? '') !== '', 'A refused load is a failure: ' . json_encode($result));
	enforceCheck(!str_contains($compiled(), $allow), 'An inverted pass stays closed while its table is not loaded.');
	$before = count($loads);
	$count = $critical();
	$result = $service->update(now: 2100);
	enforceCheck(count($loads) === $before + 2 && ($result['blocklist']['error'] ?? '') !== '', 'A failed load is retried on the next run.');
	enforceCheck($critical() === $count + 1, 'The refused block list stays announced.');
	$refuse = [];
	$count = $critical();
	$service->update(now: 2200);
	enforceCheck(str_contains($compiled(), $allow) && $critical() === $count, 'A successful load ends the failure.');
	$status = $policy->status();
	enforceCheck($status['configured_sha256'] === $status['active_sha256'], 'The rule that waited for its table is applied again.');

	// Before an activation the tables are filled first; an inverted pass without its members stops it.
	$candidate = SavedCandidate::fromDocument($store->document(), lookup: static fn(array $n): array => array_fill_keys($n, [4 => ['192.0.2.80'], 6 => []]));
	enforceCheck($candidate->openInversions() === ['allowlist'], 'The inverted tables of a candidate.');
	$refuse = [UrlTables::tableName('allowlist')];
	try {
		$tables->preload($candidate->urlTables(), $candidate->openInversions());
		throw new LogicException('An activation went ahead without the inverted table.');
	} catch (RuntimeException) {
	}
	$refuse = [UrlTables::tableName('blocklist')];
	$tables->preload($candidate->urlTables(), $candidate->openInversions());

	// A list that does not fit the packet filter is refused before it is accepted.
	$refuse = [];
	$store->save(str_replace(['<blockbogons></blockbogons>', '<blockbogons/>', '</hostname>'], ['', '', '</hostname><maximumtableentries>3</maximumtableentries>'], $store->read()));
	$bodies['https://lists.example.org/blocklist.txt'] = "203.0.113.1\n203.0.113.2\n203.0.113.3\n";
	$result = $service->update(true, 'blocklist', 3000);
	enforceCheck(str_contains($result['blocklist']['error'], 'Maximum Table Entries'), 'The table entry limit: ' . json_encode($result));
	enforceCheck(file_get_contents($tables->file('blocklist')) === "203.0.113.1\n", 'The last good list stays.');
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $file) {
		$file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	}
	rmdir($dir);
}
echo "Refused list loads are retried and reported, inverted passes stay closed and unenforced blocks are announced.\n";
