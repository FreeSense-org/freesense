<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Notifications\Dispatcher;
use FreeSense\Notifications\GatewayAlarm;
use FreeSense\Notifications\Https\HttpsPoster;
use FreeSense\Notifications\Notice;
use FreeSense\Notifications\NoticeInbox;
use FreeSense\Notifications\NoticeQueue;
use FreeSense\Notifications\NotificationContext;
use FreeSense\Notifications\NotifierFactory;
use FreeSense\Notifications\Severity;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/FakeSmtpServer.php';
require __DIR__ . '/FakeHttpsTransport.php';

function checkInbox(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

function inboxDir(): string {
	$dir = sys_get_temp_dir() . '/fs-inbox-' . bin2hex(random_bytes(6));
	mkdir($dir, 0700);
	return $dir;
}

function inboxRemove(string $path): void {
	foreach (scandir($path) ?: [] as $entry) {
		if ($entry !== '.' && $entry !== '..') is_dir("$path/$entry") ? inboxRemove("$path/$entry") : unlink("$path/$entry");
	}
	rmdir($path);
}

$root = inboxDir();
try {
	$now = 1700000000;
	$clock = static function () use (&$now): int { return $now; };
	$inbox = new NoticeInbox("$root/a", $clock);
	$make = static function (Severity $s, string $subject, string $body = '', string $source = 'gateway', string $url = '') use (&$now): Notice {
		return Notice::create($s, $subject, $body, $now, $source, $url);
	};

	// Empty, then newest first.
	checkInbox($inbox->list() === [] && $inbox->counts() === ['unread' => 0, 'total' => 0, 'highest' => null], 'An empty inbox');
	$first = $inbox->add($make(Severity::Info, 'First'));
	$now += 5;
	$second = $inbox->add($make(Severity::Error, 'Second', "line one\nline two", 'config', '/diagnostics/configuration-history'));
	$now += 5;
	$third = $inbox->add($make(Severity::Warning, 'Third'));
	$list = $inbox->list();
	checkInbox(array_column($list, 'subject') === ['Third', 'Second', 'First'], 'Newest first');
	checkInbox(preg_match(NoticeInbox::ID_PATTERN, $first['id']) === 1 && $list[1]['url'] === '/diagnostics/configuration-history' && $list[1]['body'] === "line one\nline two"
		&& $list[1]['source'] === 'config' && $list[1]['count'] === 1 && $list[1]['read'] === false, 'The stored record');
	checkInbox($inbox->counts() === ['unread' => 3, 'total' => 3, 'highest' => 'error'], 'Counts and the highest severity');

	// Private files: directory 0700, one 0600 file per notice, nothing else left behind.
	$files = glob("$root/a/n-*.json");
	checkInbox(count($files) === 3 && array_all($files, static fn(string $f): bool => (fileperms($f) & 0777) === 0600) && (fileperms("$root/a") & 0777) === 0700, 'Private files');
	checkInbox(glob("$root/a/.tmp-*") === [], 'No temporary files remain');

	// A repeat within the hour folds into a count and becomes unread again; an hour later it is a new row.
	$inbox->markRead();
	checkInbox($inbox->counts()['unread'] === 0 && $inbox->counts()['highest'] === null, 'Mark all read');
	$now += 60;
	$folded = $inbox->add($make(Severity::Warning, 'Third'));
	checkInbox($folded['id'] === $third['id'] && $folded['count'] === 2 && $folded['read'] === false && count($inbox->list()) === 3, 'A repeat folds');
	checkInbox($inbox->list()[0]['id'] === $third['id'], 'The folded notice is newest');
	$now += NoticeInbox::FOLD_SECONDS;
	$again = $inbox->add($make(Severity::Warning, 'Third'));
	checkInbox($again['id'] !== $third['id'] && $again['count'] === 1 && count($inbox->list()) === 4, 'The same notice an hour later is new');
	$inbox->add($make(Severity::Warning, 'Third', '', 'config'));
	checkInbox(count($inbox->list()) === 5, 'A different source does not fold');

	// Mark one read, dismiss, clear: idempotent.
	$id = $inbox->list()[0]['id'];
	checkInbox($inbox->markRead($id) === 1 && $inbox->markRead($id) === 0, 'Mark one read twice');
	checkInbox($inbox->dismiss($id) === true && $inbox->dismiss($id) === false && $inbox->dismiss('not-an-id') === false
		&& $inbox->dismiss('../../etc/passwd') === false, 'Dismiss is idempotent and validates the id');
	checkInbox($inbox->has($first['id']) && !$inbox->has($id) && !$inbox->has('zzz'), 'has()');
	checkInbox($inbox->clear() === 4 && $inbox->list() === [] && $inbox->clear() === 0, 'Clear twice');

	// Retention: 200 entries (oldest dropped on write) and 30 days.
	$cap = new NoticeInbox("$root/cap", $clock);
	for ($n = 0; $n < NoticeInbox::MAX_ENTRIES + 15; $n++) {
		$now += 1;
		$cap->add($make(Severity::Info, "Notice $n"));
	}
	$list = $cap->list();
	checkInbox(count($list) === NoticeInbox::MAX_ENTRIES && $list[0]['subject'] === 'Notice ' . (NoticeInbox::MAX_ENTRIES + 14) && $list[199]['subject'] === 'Notice 15'
		&& count(glob("$root/cap/n-*.json")) === NoticeInbox::MAX_ENTRIES, 'The 200 newest are kept');
	$now += NoticeInbox::MAX_AGE_SECONDS + 1;
	checkInbox($cap->list() === [] && glob("$root/cap/n-*.json") === [], 'Notices older than 30 days are removed');
	$cap->add($make(Severity::Info, 'Fresh'));
	checkInbox(count($cap->list()) === 1, 'A fresh notice survives the pruning');

	// Damaged, oversized, mismatched and foreign files are removed and never listed.
	$bad = new NoticeInbox("$root/bad", $clock);
	$good = $bad->add($make(Severity::Info, 'Good'));
	$record = static fn(string $id, string $severity): string => json_encode(['id' => $id, 'severity' => $severity, 'source' => 'x', 'subject' => 's', 'body' => '', 'url' => '',
		'created' => 1, 'last' => $GLOBALS['now'], 'count' => 1, 'read' => false]);
	file_put_contents("$root/bad/n-1700000000aaaaaaaaaaaa.json", '{broken');
	file_put_contents("$root/bad/n-1700000000bbbbbbbbbbbb.json", $record('1700000000cccccccccccc', 'info'));
	file_put_contents("$root/bad/n-1700000000dddddddddddd.json", str_repeat('x', 70000));
	file_put_contents("$root/bad/n-1700000000eeeeeeeeeeee.json", $record('1700000000eeeeeeeeeeee', 'bogus'));
	file_put_contents("$root/bad/notes.txt", 'keep');
	checkInbox(array_column($bad->list(), 'id') === [$good['id']] && glob("$root/bad/n-*.json") === ["$root/bad/n-{$good['id']}.json"]
		&& is_file("$root/bad/notes.txt"), 'Damaged files are removed');
	// A record edited on disk is cleaned again before it is listed.
	$edited = json_decode((string)file_get_contents("$root/bad/n-{$good['id']}.json"), true);
	$edited['url'] = 'https://evil.test/';
	$edited['subject'] = "Tab\x07bell";
	$edited['source'] = 'Not A Slug!';
	file_put_contents("$root/bad/n-{$good['id']}.json", json_encode($edited));
	$row = $bad->list()[0];
	checkInbox($row['url'] === '' && $row['subject'] === 'Tab bell' && $row['source'] === 'system', 'Records are cleaned on read');

	// Notice text: unsafe URLs are dropped, control characters stripped, HTML kept as inert text.
	foreach (['https://evil.test/x', '//evil.test/x', 'javascript:alert(1)', '/ok path', "/a\nb", '/<script>', '/' . str_repeat('a', 300), ''] as $url) {
		checkInbox(Notice::create(Severity::Info, 's', '', 0, 'gateway', $url)->url === '', 'Unsafe URL dropped: ' . substr($url, 0, 20));
	}
	checkInbox(Notice::create(Severity::Info, 's', '', 0, 'gateway', '/status/gateways?if=lan&x=1%20')->url === '/status/gateways?if=lan&x=1%20', 'A local path is kept');
	checkInbox(Notice::create(Severity::Info, 's', '', 0, 'Bad Source', '')->source === 'system'
		&& Notice::create(Severity::Info, 's', '', 0, 'gateway-1', '')->source === 'gateway-1', 'Source slug');
	$xss = new NoticeInbox("$root/xss", $clock);
	$stored = $xss->add(Notice::create(Severity::Warning, "<img src=x onerror=alert(1)>\x00\u{202e}", "<script>alert(1)</script>\r\nsecond\x1b[31m",
		0, 'gateway', 'javascript:alert(1)'));
	$text = (string)file_get_contents("$root/xss/n-{$stored['id']}.json");
	checkInbox($stored['subject'] === '<img src=x onerror=alert(1)>' && $stored['body'] === "<script>alert(1)</script>\nsecond[31m" && $stored['url'] === ''
		&& !str_contains($text, "\x1b") && !str_contains($text, "\u{202e}"), 'Control characters are stripped and markup stays text: ' . json_encode($stored));
	checkInbox(strlen(Notice::create(Severity::Info, str_repeat('s', 500), str_repeat('b', 40000), 0)->subject) === 200, 'Subject limit');

	// Concurrent writers: the lock keeps every notice and every file valid.
	$racing = "$root/race";
	$script = 'require "' . dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php"; $i = new FreeSense\Notifications\NoticeInbox($argv[1], fn() => 1700000000);'
		. 'for ($n = 0; $n < 20; $n++) $i->add(FreeSense\Notifications\Notice::create(FreeSense\Notifications\Severity::Info, $argv[2] . $n, "", 1700000000));';
	$processes = [];
	foreach (['a', 'b', 'c', 'd'] as $tag) {
		$processes[] = proc_open([PHP_BINARY, '-r', $script, $racing, $tag], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
	}
	foreach ($processes as $process) proc_close($process);
	$all = (new NoticeInbox($racing, static fn(): int => 1700000000))->list();
	checkInbox(count($all) === 80 && count(array_unique(array_column($all, 'id'))) === 80, 'Concurrent writers keep every notice: ' . count($all));

	// Dispatcher: the inbox is written without any channel, with channels unchanged, and local-only skips them.
	$document = static fn(bool $mail): DOMDocument => ConfigurationDocument::parse(
		'<freesense format="2.0"><system><hostname>edge</hostname><domain>lab.test</domain></system><notifications>'
		. ($mail
			? '<smtp><ipaddress>localhost</ipaddress><notifyemailaddress>ops@lab.test</notifyemailaddress><username>mailer</username><password>S3cret-pass</password></smtp>'
			: '') . '</notifications></freesense>');
	$net = new FakeHttpsTransport();
	$factory = new NotifierFactory(new FakeSmtpServer(['auth' => true]), new HttpsPoster($net, $net));
	$channels = false;
	$dispatcher = new Dispatcher(static function () use (&$channels, $document): NotificationContext { return NotificationContext::fromDocument($document($channels)); },
		$factory, new NoticeQueue("$root/q", $clock), new NoticeInbox("$root/d", $clock), $clock);
	$inboxOnly = new NoticeInbox("$root/d", $clock);
	checkInbox($dispatcher->send(Severity::Warning, 'No channel', 'body', 'gateway', '/status/gateways') === false, 'send() reports that no channel was queued');
	$row = $inboxOnly->list()[0] ?? [];
	checkInbox(($row['subject'] ?? '') === 'No channel' && $row['source'] === 'gateway' && $row['url'] === '/status/gateways'
		&& glob("$root/q/n-*.json") === [], 'The inbox is written when no channel is active');
	$channels = true;
	checkInbox($dispatcher->send(Severity::Error, 'With channel', '') === true && count(glob("$root/q/n-*.json")) === 1
		&& $inboxOnly->list()[0]['source'] === 'system', 'A channel is queued as before and the inbox too');
	checkInbox($dispatcher->send(Severity::Error, 'With channel', '') === false && $inboxOnly->list()[0]['count'] === 2, 'The channel hold-back repeats but the inbox folds');
	checkInbox($dispatcher->send(Severity::Error, 'Local only', '', 'config', '', true) === false && count(glob("$root/q/n-*.json")) === 1
		&& $inboxOnly->list()[0]['subject'] === 'Local only', 'localOnly skips the channels');

	// Gateway alarm: down once, up once, silent while unknown.
	$alarm = new GatewayAlarm($dispatcher, "$root/state/alarm.json");
	$read = static fn(string $health): array => ['wan' => ['name' => 'WAN_DHCP', 'health' => $health]];
	checkInbox($alarm->observe($read('healthy')) === [] && $alarm->observe($read('unavailable')) === [], 'A first healthy reading and an unavailable observer are silent');
	checkInbox($alarm->observe($read('high_loss')) === ['wan:down'] && $inboxOnly->list()[0]['subject'] === 'Gateway WAN_DHCP is down'
		&& $inboxOnly->list()[0]['severity'] === 'warning'
		&& $inboxOnly->list()[0]['source'] === 'gateway' && $inboxOnly->list()[0]['url'] === '/status/gateways', 'Down raises a warning');
	checkInbox($alarm->observe($read('high_latency')) === [] && $alarm->observe($read('unmonitored')) === []
		&& $alarm->observe($read('unavailable')) === [], 'Still down or unknown is silent');
	checkInbox($alarm->observe($read('warning')) === ['wan:up'] && $inboxOnly->list()[0]['subject'] === 'Gateway WAN_DHCP is up again'
		&& $inboxOnly->list()[0]['severity'] === 'info', 'Up raises an info');
	checkInbox((new GatewayAlarm($dispatcher, "$root/state/alarm.json"))->observe($read('healthy')) === []
		&& (fileperms("$root/state/alarm.json") & 0777) === 0600, 'The state survives a restart and is private');
	$fresh = new GatewayAlarm($dispatcher, "$root/state2/alarm.json");
	checkInbox($fresh->observe($read('high_loss')) === ['wan:down'], 'A gateway first seen down is announced');
} finally {
	inboxRemove($root);
}

echo "Notice inbox: order, folding, retention, private files, damaged files, injection, concurrency, dispatcher and gateway alarm passed.\n";
