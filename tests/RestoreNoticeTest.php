<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\Backup\RestoreConfigurationForm;
use FreeSense\Notifications\Dispatcher;
use FreeSense\Notifications\NoticeInbox;
use FreeSense\Notifications\NoticeQueue;
use FreeSense\Notifications\NotificationContext;
use FreeSense\Notifications\NotifierFactory;
use FreeSense\Notifications\Https\HttpsPoster;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/FakeSmtpServer.php';
require __DIR__ . '/FakeHttpsTransport.php';

function checkRestore(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

$directory = sys_get_temp_dir() . '/fs-restore-notice-' . bin2hex(random_bytes(6));
mkdir($directory, 0700);
try {
	$config = static fn(string $device): string => '<freesense format="2.0"><system><hostname>edge</hostname><domain>lab.test</domain></system>'
		. '<interfaces><lan><if>' . $device . '</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces></freesense>';
	$store = new ConfigurationStore($directory);
	$store->save($config('em1'));
	$store->save($config('em2'));
	$id = array_key_first((array)$store->backupIndex()['revisions']);
	checkRestore(is_string($id), 'A saved backup is listed: ' . json_encode($store->backupIndex()));
	$revision = $store->compareBackup($id, true)['editRevision'];
	$clock = static fn(): int => 1700000000;
	$net = new FakeHttpsTransport();
	$inbox = new NoticeInbox("$directory/inbox", $clock);
	$dispatcher = new Dispatcher(static fn(): NotificationContext => NotificationContext::fromDocument($store->document()),
		new NotifierFactory(new FakeSmtpServer(['auth' => true]), new HttpsPoster($net, $net)), new NoticeQueue("$directory/queue", $clock), $inbox, $clock);
	$form = new RestoreConfigurationForm($dispatcher);
	checkRestore($form->path() === '/api/v1/diagnostics/configuration-history/restore' && $form->permission() === ApiPermission::RestoreConfigurationHistory, 'Unchanged contract');

	// A refused restore announces nothing.
	try {
		$form->execute($store, ['id' => $id, 'revision' => str_repeat('0', 64)], static fn() => null);
		throw new RuntimeException('A stale revision was accepted.');
	} catch (FormError $error) {
		checkRestore($error->status === 409 && $inbox->list() === [], 'A refused restore raises no notice');
	}
	// A completed restore raises one warning that names the revision and the sections and links to the history page.
	$result = $form->execute($store, ['id' => $id, 'revision' => $revision], static fn() => null);
	checkRestore(($result['restored'] ?? []) !== [], 'The restore ran: ' . json_encode($result));
	$rows = $inbox->list();
	checkRestore(count($rows) === 1 && $rows[0]['severity'] === 'warning' && $rows[0]['subject'] === 'Configuration restored' && $rows[0]['source'] === 'config'
		&& $rows[0]['url'] === '/diagnostics/configuration-history' && str_contains($rows[0]['body'], $id)
			&& str_contains($rows[0]['body'], 'Interfaces'), 'The restore is in the inbox: ' . json_encode($rows));
	// A broken notice path never turns a completed restore into an error.
	file_put_contents("$directory/blocked", 'x');
	$broken = new Dispatcher(static fn(): NotificationContext => NotificationContext::fromDocument($store->document()),
		new NotifierFactory(new FakeSmtpServer(['auth' => true]), new HttpsPoster($net, $net)), new NoticeQueue("$directory/queue2", $clock),
		new NoticeInbox("$directory/blocked/inbox", $clock), $clock);
	$store->save($config('em3'));
	$id2 = array_key_first((array)$store->backupIndex()['revisions']);
	$again = (new RestoreConfigurationForm($broken))->execute($store, ['id' => $id2, 'revision' => $store->compareBackup($id2, true)['editRevision']], static fn() => null);
	checkRestore(($again['restored'] ?? []) !== [], 'The restore survives an unavailable inbox');
} finally {
	$remove = static function (string $path) use (&$remove): void {
		foreach (scandir($path) ?: [] as $entry) {
			if ($entry !== '.' && $entry !== '..') is_dir("$path/$entry") ? $remove("$path/$entry") : unlink("$path/$entry");
		}
		rmdir($path);
	};
	if (is_dir($directory)) $remove($directory);
}

echo "Restore notice: a completed restore raises one notice, a refused one none, and an unavailable inbox does not fail it.\n";
