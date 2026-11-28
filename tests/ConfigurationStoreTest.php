<?php
declare(strict_types=1);

/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Exercise fresh-install and recovery contracts against an isolated directory. */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\ConfigurationHistory;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function expectConfig(bool $matches, string $description): void
{
	if (!$matches) {
		throw new RuntimeException($description);
	}
}

if (($argv[1] ?? null) === '--increment') {
	$store = new ConfigurationStore($argv[2]);
	for ($i = 0; $i < 10; $i++) {
		$store->update(static function (string $xml): string {
			return preg_replace_callback('/<count>(\d+)<\/count>/',
				static fn (array $m): string => '<count>' . (1 + (int)$m[1]) . '</count>', $xml);
		});
	}
	exit(0);
}

$dir = sys_get_temp_dir() . '/freesense-config-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$initial = $store->read();
	$config = '<freesense format="2.0"><interfaces/><count>0</count></freesense>';
	$store->save($config);
	$store->initialize();
	expectConfig($store->read() === $config, 'Initialization must preserve saved settings.');
	foreach (['', '<pfsense><version>1.1</version></pfsense>', '<freesense/>', '<x',
		'<!DOCTYPE freesense><freesense format="2.0"/>'] as $invalid) {
		try {
			$store->restore($invalid);
			throw new RuntimeException('Accepted incompatible backup.');
		} catch (InvalidArgumentException) {
			expectConfig($store->read() === $config, 'Refused input changed configuration.');
		}
	}
	try {
		$store->update(static fn () => throw new LogicException('interrupted'));
	} catch (LogicException) {
		expectConfig($store->read() === $config, 'Interrupted edit changed configuration.');
	}
	$reader = $store->withLockedDocument(static function () use (&$pipes) {
		return proc_open([PHP_BINARY, '-r', 'echo "ready\n"; fgets(STDIN);'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w']], $pipes);
	});
	try {
		expectConfig(is_resource($reader) && fgets($pipes[1]) === "ready\n", 'Could not test exec lock inheritance.');
		$probe = fopen($dir . '/config.lock', 'c');
		try {
			expectConfig(flock($probe, LOCK_EX | LOCK_NB), 'A process started by the config transaction inherited its lock.');
		} finally {
			fclose($probe);
		}
	} finally {
		fclose($pipes[0]);
		fclose($pipes[1]);
		proc_close($reader);
	}
	$historyBefore = $store->recentBackups();
	$noChange = $store->editDocument(static fn(DOMDocument $doc): string => $doc->documentElement->tagName);
	expectConfig($noChange === 'freesense' && $store->read() === $config && $store->recentBackups() === $historyBefore,
		'An untouched DOM must preserve original bytes and backup history.');
	try {
		$store->editDocument(static function (DOMDocument $doc): void {
			$doc->documentElement->appendChild($doc->createElement('notcommitted'));
			throw new LogicException('operation refused');
		});
		throw new RuntimeException('Failed DOM operation returned.');
	} catch (LogicException) {
		expectConfig($store->read() === $config && $store->recentBackups() === $historyBefore,
			'A failed DOM transaction committed changes.');
	}
	try {
		$store->editDocument(static fn(DOMDocument $doc) => $doc->documentElement->setAttribute('format', 'invalid'));
		throw new RuntimeException('Invalid DOM operation committed.');
	} catch (InvalidArgumentException) {
		expectConfig($store->read() === $config && $store->recentBackups() === $historyBefore,
			'An invalid DOM transaction changed the primary or history.');
	}
	$workers = [];
	for ($i = 0; $i < 3; $i++) {
		$workers[] = proc_open([PHP_BINARY, __FILE__, '--increment', $dir], [], $pipes);
	}
	foreach ($workers as $worker) {
		expectConfig(is_resource($worker) && proc_close($worker) === 0, 'Concurrent writer failed.');
	}
	expectConfig(str_contains($store->read(), '<count>30</count>'), 'Concurrent edits were lost.');
	$history = $store->recentBackups();
	expectConfig(count($history) === ConfigurationHistory::DEFAULT_LIMIT && !in_array('', $history, true), 'default number of recoverable configurations');
	$newest = array_key_first($history);
	$store->restoreBackup($newest);
	expectConfig(str_contains($store->read(), '<count>29</count>'), 'latest snapshot is the previous committed state');
	$store->restoreBackup(array_key_first($store->recentBackups()));
	expectConfig(str_contains($store->read(), '<count>30</count>'), 'a restore can itself be undone');
	$saved = $store->read();
	$path = $dir . '/config-history.json';
	expectConfig((fileperms($path) & 0777) === 0600, 'history must be private');
	$record = file_get_contents($path);
	$bad = json_decode($record, true, flags: JSON_THROW_ON_ERROR);
	$bad['entries'][0]['xml'] = '<tampered/>';
	file_put_contents($path, json_encode($bad, JSON_THROW_ON_ERROR));
	try {
		$store->restoreBackup($newest);
		throw new LogicException('Tampered backups accepted.');
	} catch (RuntimeException) {
		expectConfig($store->read() === $saved, 'history corruption must preserve the primary');
	}
	file_put_contents($path, $record);
	// Existing refactor histories were stored as a bare array.
	file_put_contents($path, json_encode(json_decode($record, true, flags: JSON_THROW_ON_ERROR)['entries'], JSON_THROW_ON_ERROR));
	$settings = $store->backupIndex()['retention'];
	$authorize = static fn(DOMDocument $document) => expectConfig($document->documentElement->tagName === 'freesense', 'unexpected document');
	$store->setBackupRetention(2, $settings['editRevision'], $authorize);
	expectConfig(count($store->recentBackups()) === 2 && $store->read() === $saved, 'retention prunes only prior revisions');
	try {
		$store->setBackupRetention(0, $settings['editRevision'], $authorize);
		throw new LogicException('stale settings accepted');
	} catch (DomainException) {
		expectConfig(count($store->recentBackups()) === 2, 'stale settings pruned backups');
	}
	$store->setBackupRetention(0, $store->backupIndex()['retention']['editRevision'], $authorize);
	$store->restore($initial);
	expectConfig($store->recentBackups() === [], 'opt-out saved a backup');
	$store->setBackupRetention(null, $store->backupIndex()['retention']['editRevision'], $authorize);
	expectConfig($store->recentBackups() === [], 'pruned revisions reappeared');
	$store->save($saved);
	expectConfig(count($store->recentBackups()) === 1 && $store->backupIndex()['retention']['limit'] === null, 'default retention did not resume');
	$store->restore($initial);
	expectConfig($store->read() === $initial, 'Backup restore changed bytes.');
	expectConfig((fileperms($dir . '/config.xml') & 0777) === 0600, 'Private mode lost.');
	echo "ConfigurationStoreTest OK\n";
} finally {
	foreach (array_diff(scandir($dir), ['.', '..']) as $file) {
		unlink($dir . '/' . $file);
	}
	rmdir($dir);
}
