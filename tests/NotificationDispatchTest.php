<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Notifications\CertificateExpiry;
use FreeSense\Notifications\CertificateExpiryNotifier;
use FreeSense\Notifications\CertificateExpirySettings;
use FreeSense\Notifications\Channel;
use FreeSense\Notifications\Channels\ConsoleBell;
use FreeSense\Notifications\Dispatcher;
use FreeSense\Notifications\Https\HttpsFailure;
use FreeSense\Notifications\Https\HttpsPoster;
use FreeSense\Notifications\Https\HttpsResponse;
use FreeSense\Notifications\NoticeInbox;
use FreeSense\Notifications\NoticeQueue;
use FreeSense\Notifications\NotificationContext;
use FreeSense\Notifications\NotificationTester;
use FreeSense\Notifications\NotifierFactory;
use FreeSense\Notifications\Severity;
use FreeSense\Notifications\TestThrottle;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/FakeSystemFacts.php';
require __DIR__ . '/FakeSmtpServer.php';
require __DIR__ . '/FakeHttpsTransport.php';

function checkDispatch(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

function tempDir(): string {
	$dir = sys_get_temp_dir() . '/fs-notify-' . bin2hex(random_bytes(6));
	mkdir($dir, 0700);
	return $dir;
}

function removeTree(string $path): void {
	foreach (scandir($path) ?: [] as $entry) {
		if ($entry !== '.' && $entry !== '..') is_dir("$path/$entry") ? removeTree("$path/$entry") : unlink("$path/$entry");
	}
	rmdir($path);
}

function configured(bool $smtp = true, bool $telegram = true, bool $webhook = true, bool $smtpDisabled = false): DOMDocument {
	return ConfigurationDocument::parse('<freesense format="2.0"><system><hostname>edge</hostname><domain>lab.test</domain></system><notifications>'
		. ($smtp
			? '<smtp>' . ($smtpDisabled ? '<disable/>' : '')
			. '<ipaddress>localhost</ipaddress><notifyemailaddress>ops@lab.test</notifyemailaddress><username>mailer</username><password>S3cret-pass</password></smtp>'
			: '')
		. ($telegram ? '<telegram><enabled/><api>123456789:ABCdef_ghiJKL</api><chatid>-100123</chatid></telegram>' : '')
		. ($webhook ? '<webhook><enabled/><url>https://hooks.lab.test/services/T000/s3cr3tTokenValue</url></webhook>' : '')
		. '</notifications></freesense>');
}

$dir = tempDir();
try {
	$now = 1700000000;
	$clock = static function () use (&$now): int { return $now; };
	$smtp = new FakeSmtpServer(['auth' => true]);
	$net = new FakeHttpsTransport(['api.telegram.org' => ['149.154.167.220'], 'hooks.lab.test' => ['203.0.113.7']]);
	$factory = new NotifierFactory($smtp, new HttpsPoster($net, $net));
	$document = configured();
	$dispatcher = new Dispatcher(static function () use (&$document): NotificationContext { return NotificationContext::fromDocument($document); },
		$factory, new NoticeQueue("$dir/q", $clock), new NoticeInbox("$dir/q" . '-inbox', $clock), $clock);

	// Callers announce an event with one call; it queues and returns without touching the network.
	checkDispatch($dispatcher->send(Severity::Warning, 'Gateway WAN_DHCP is down', "Packet loss 100%\nSince 10:00") === true, 'Queued');
	checkDispatch($smtp->opened === [] && $net->requests === [], 'send() does no network I/O');
	$files = array_values(array_filter(scandir("$dir/q"), static fn(string $f): bool => str_starts_with($f, 'n-')));
	checkDispatch(count($files) === 1 && (fileperms("$dir/q/{$files[0]}") & 0777) === 0600 && (fileperms("$dir/q") & 0777) === 0700, 'A private spool');
	foreach (new DirectoryIterator("$dir/q") as $file) {
		if (!$file->isFile()) continue;
		$text = (string)file_get_contents($file->getPathname());
		foreach (['S3cret-pass', 'ABCdef_ghiJKL', 's3cr3t', 'mailer'] as $secret) checkDispatch(!str_contains($text, $secret), 'The spool holds a secret');
	}
	// An identical notice within the hour is held back; a different one, or the same one an hour later, is queued.
	checkDispatch($dispatcher->send(Severity::Warning, 'Gateway WAN_DHCP is down', "Packet loss 100%\nSince 10:00") === false, 'Repeat suppressed');
	checkDispatch($dispatcher->send(Severity::Warning, 'Gateway WAN_DHCP is down', 'Different body') === true, 'A different notice is queued');
	$now += NoticeQueue::REPEAT_SECONDS;
	checkDispatch($dispatcher->send(Severity::Warning, 'Gateway WAN_DHCP is down', 'Different body') === true, 'The same notice an hour later is queued');

	// Flush delivers to every enabled channel once and empties the queue.
	$results = $dispatcher->flush();
	checkDispatch(count($results) === 9 && array_all($results, static fn($r): bool => $r->ok), 'Three notices on three channels: ' . count($results));
	checkDispatch($smtp->mail['to'] === 'ops@lab.test' && count($net->requests) === 6 && $dispatcher->flush() === [], 'Delivered once, queue empty');
	checkDispatch($net->requests[0]['request']->host === 'api.telegram.org' && $net->requests[1]['request']->host === 'hooks.lab.test', 'Telegram then webhook');

	// Channels that are off, incomplete or disabled receive nothing.
	foreach ([[false, false, false, false], [true, false, false, true], [false, true, false, false], [false, false, true, false]] as $i => [$s, $t, $w, $disabled]) {
		$document = configured($s, $t, $w, $disabled);
		$net->requests = [];
		$smtp = new FakeSmtpServer(['auth' => true]);
		$factory = new NotifierFactory($smtp, new HttpsPoster($net, $net));
		$dispatcher = new Dispatcher(static function () use (&$document): NotificationContext { return NotificationContext::fromDocument($document);
			}, $factory, new NoticeQueue("$dir/c$i", $clock), new NoticeInbox("$dir/c$i" . '-inbox', $clock), $clock);
		$queued = $dispatcher->send(Severity::Info, 'Case ' . $i, 'body');
		$dispatcher->flush();
		$expect = [false, false, true, true][$i];
		checkDispatch($queued === $expect && count($net->requests) === ($expect ? 1 : 0) && $smtp->opened === [], "Enabled-only delivery, case $i");
	}

	// A channel switched off after queuing is dropped at flush time (no stale delivery).
	$document = configured(false, true, false);
	$net->requests = [];
	$dispatcher = new Dispatcher(static function () use (&$document): NotificationContext { return NotificationContext::fromDocument($document); },
		new NotifierFactory(new FakeSmtpServer(['auth' => true]), new HttpsPoster($net, $net)), new NoticeQueue("$dir/off", $clock),
			new NoticeInbox("$dir/off" . '-inbox', $clock), $clock);
	$dispatcher->send(Severity::Info, 'Queued while on', 'x');
	$document = configured(false, false, false);
	checkDispatch($dispatcher->flush() === [] && $net->requests === [], 'A channel switched off in the meantime gets nothing');

	// Transient failures are retried up to five times, then dropped. Refusals are not retried.
	$document = configured(false, false, true);
	$net = new FakeHttpsTransport(['hooks.lab.test' => ['203.0.113.7']], new HttpsResponse(503, ''));
	$dispatcher = new Dispatcher(static function () use (&$document): NotificationContext { return NotificationContext::fromDocument($document); },
		new NotifierFactory(new FakeSmtpServer(['auth' => true]), new HttpsPoster($net, $net)), new NoticeQueue("$dir/retry", $clock),
			new NoticeInbox("$dir/retry" . '-inbox', $clock), $clock);
	$dispatcher->send(Severity::Error, 'Retry me', 'x');
	for ($attempt = 1; $attempt <= Dispatcher::MAX_ATTEMPTS + 2; $attempt++) {
		$made = count($dispatcher->flush());
		checkDispatch($made === ($attempt <= Dispatcher::MAX_ATTEMPTS ? 1 : 0), "Attempt $attempt made $made deliveries");
	}
	$net = new FakeHttpsTransport(['hooks.lab.test' => ['203.0.113.7']], new HttpsResponse(404, ''));
	$dispatcher = new Dispatcher(static function () use (&$document): NotificationContext { return NotificationContext::fromDocument($document); },
		new NotifierFactory(new FakeSmtpServer(['auth' => true]), new HttpsPoster($net, $net)), new NoticeQueue("$dir/final", $clock),
			new NoticeInbox("$dir/final" . '-inbox', $clock), $clock);
	$dispatcher->send(Severity::Error, 'Refused', 'x');
	checkDispatch(count($dispatcher->flush()) === 1 && $dispatcher->flush() === [], 'A refusal is not retried');
	// A notice that is too old is discarded without delivery.
	$dispatcher->send(Severity::Error, 'Old', 'x');
	$now += NoticeQueue::MAX_AGE_SECONDS + 1;
	checkDispatch($dispatcher->flush() === [], 'Expired notices are dropped');

	// The spool is bounded and damaged files are removed, not trusted.
	$queue = new NoticeQueue("$dir/bound", $clock);
	foreach (range(1, NoticeQueue::MAX_ENTRIES + 20) as $n) {
		$queue->enqueue(\FreeSense\Notifications\Notice::create(Severity::Info, "Notice $n", 'x', $now), [Channel::Email]);
	}
	checkDispatch(count($queue->entries()) === NoticeQueue::MAX_ENTRIES, 'Spool bound');
	file_put_contents("$dir/bound/n-" . sprintf('%010d', $now) . 'aaaaaaaaaaaa.json', '{"severity":"info","subject":[1],"body":"x","created":1,"channels":["email"],"attempts":0}');
	file_put_contents("$dir/bound/n-" . sprintf('%010d', $now) . 'bbbbbbbbbbbb.json', 'not json');
	checkDispatch(count($queue->entries()) === NoticeQueue::MAX_ENTRIES && count(glob("$dir/bound/n-*.json")) === NoticeQueue::MAX_ENTRIES, 'Damaged entries are removed');
	checkDispatch($queue->enqueue(\FreeSense\Notifications\Notice::create(Severity::Info, 'No channel', 'x', $now), []) === false, 'No channel, nothing queued');

	// sendNow queues and delivers in one step.
	$document = configured(true, false, false);
	$smtp = new FakeSmtpServer(['auth' => true]);
	$dispatcher = new Dispatcher(static function () use (&$document): NotificationContext { return NotificationContext::fromDocument($document); },
		new NotifierFactory($smtp, new HttpsPoster($net, $net)), new NoticeQueue("$dir/now", $clock), new NoticeInbox("$dir/now" . '-inbox', $clock), $clock);
	$now += 10;
	$results = $dispatcher->sendNow(Severity::Critical, 'Now', 'urgent');
	checkDispatch(count($results) === 1 && $results[0]->ok && $smtp->mail !== null && str_contains($smtp->data, 'Severity: Critical'), 'sendNow');

	// The tester: saved settings, even while switched off, one result per call, rate limited, no secrets.
	$tick = $now;
	$testClock = static function () use (&$tick): int { return $tick; };
	$document = configured(true, true, true, true);
	$smtp = new FakeSmtpServer(['auth' => true]);
	$net = new FakeHttpsTransport(['api.telegram.org' => ['149.154.167.220'], 'hooks.lab.test' => ['203.0.113.7']]);
	$tester = new NotificationTester(new NotifierFactory($smtp, new HttpsPoster($net, $net)), new TestThrottle("$dir/t", $testClock),
		new NoticeInbox("$dir/tester-inbox", $testClock), $testClock);
	$context = NotificationContext::fromDocument($document);
	$result = $tester->run(Channel::Email, $context);
	checkDispatch($result === ['ok' => true, 'message' => 'SMTP testing e-mail successfully sent'] && $smtp->mail !== null, 'A test works while SMTP is disabled');
	try {
		$tester->run(Channel::Telegram, $context);
		throw new RuntimeException('A second test inside ten seconds was allowed.');
	} catch (DomainException $error) {
		checkDispatch(str_contains($error->getMessage(), '10 seconds'), 'Throttle message');
	}
	$tick += TestThrottle::SECONDS;
	checkDispatch($tester->run(Channel::Telegram, $context) === ['ok' => true, 'message' => 'Telegram testing message successfully sent'], 'Telegram test');
	$tick += TestThrottle::SECONDS;
	checkDispatch($tester->run(Channel::Webhook, $context) === ['ok' => true, 'message' => 'Webhook testing message successfully sent'], 'Webhook test');
	// A clock that moved backwards does not lock the page out for good.
	$tick -= 5000;
	checkDispatch($tester->run(Channel::Webhook, $context)['ok'] === true, 'Clock step back');
	// Every test that was sent shows up in the notice centre, with its channel and a link to the settings page.
	$seen = (new NoticeInbox("$dir/tester-inbox", $testClock))->list();
	checkDispatch(count($seen) >= 3 && array_all($seen, static fn(array $row): bool => $row['source'] === 'notifications' && $row['url'] === '/system/advanced/notifications'
		&& $row['severity'] === 'info' && str_starts_with($row['subject'], 'Test notification sent: ')), 'Successful tests are in the inbox');
	checkDispatch(in_array('Test notification sent: E-Mail', array_column($seen, 'subject'), true)
		&& in_array('Test notification sent: Telegram', array_column($seen, 'subject'), true), 'The inbox names the channel');
	// Failures are reported clearly, without secrets, and do not throw.
	$tick += TestThrottle::SECONDS;
	$net = new FakeHttpsTransport(['api.telegram.org' => ['149.154.167.220']], new HttpsResponse(401, '{"description":"Unauthorized"}'));
	$tester = new NotificationTester(new NotifierFactory(new FakeSmtpServer(['refuse' => true]), new HttpsPoster($net, $net)),
		new TestThrottle("$dir/t2", $testClock), new NoticeInbox("$dir/tester-inbox", $testClock), $testClock);
	$bad = $tester->run(Channel::Telegram, $context);
	checkDispatch($bad['ok'] === false && str_contains($bad['message'], 'Unauthorized') && !str_contains(json_encode($bad), 'ABCdef_ghiJKL'), 'Failed Telegram test');
	// (The clock stepped back above, so the failure is found by its subject rather than by position.)
	$failed = array_values(array_filter((new NoticeInbox("$dir/tester-inbox", static fn(): int => 1700090021))->list(),
		static fn(array $row): bool => $row['subject'] === 'Test notification failed: Telegram'))[0] ?? [];
	checkDispatch($failed['severity'] === 'warning' && $failed['subject'] === 'Test notification failed: Telegram' && str_contains($failed['body'], 'Unauthorized')
		&& !str_contains(json_encode($failed), 'ABCdef_ghiJKL'), 'A failed test is a warning in the inbox without secrets: ' . json_encode($failed));
	$tick += TestThrottle::SECONDS;
	$bad = $tester->run(Channel::Email, $context);
	checkDispatch($bad['ok'] === false && str_contains($bad['message'], 'Could not connect') && !str_contains(json_encode($bad), 'S3cret-pass'), 'Failed mail test');
	// An unconfigured channel says what is missing and does not consume the throttle.
	$empty = NotificationContext::fromDocument(configured(false, false, false));
	$tick += TestThrottle::SECONDS;
	foreach ([Channel::Email, Channel::Telegram, Channel::Webhook] as $channel) {
		$missing = $tester->run($channel, $empty);
		checkDispatch($missing['ok'] === false && str_starts_with($missing['message'], 'Unable to send'), 'Unconfigured ' . $channel->value);
	}
	checkDispatch($tester->run(Channel::Telegram, $context)['ok'] === false && true, 'The throttle was not used by unconfigured tests');
} finally {
	removeTree($dir);
}

// Certificate expiry: the warning window is the lesser of the threshold and a third of the lifetime minus a day.
$day = 86400;
$now = 1700000000;
$settings = new CertificateExpirySettings(true, false, 30);
$queueDir = tempDir();
try {
	$clock = static fn(): int => 1700000000;
	$document = configured(true, false, false);
	$smtp = new FakeSmtpServer(['auth' => true]);
	$dispatcher = new Dispatcher(static fn(): NotificationContext => NotificationContext::fromDocument($document),
		new NotifierFactory($smtp, new HttpsPoster(new FakeHttpsTransport(), new FakeHttpsTransport())),
		new NoticeQueue($queueDir, $clock), new NoticeInbox($queueDir . '/inbox', $clock), $clock);
	$notifier = new CertificateExpiryNotifier($dispatcher);
	$certs = [
		new CertificateExpiry('long-far', $now - 100 * $day, $now + 300 * $day),
		new CertificateExpiry('long-soon', $now - 335 * $day, $now + 20 * $day),
		new CertificateExpiry('short-early', $now - 1 * $day, $now + 8 * $day),
		new CertificateExpiry('short-due', $now - 20 * $day, $now + 4 * $day),
		new CertificateExpiry('expired', $now - 400 * $day, $now - 3 * $day),
		new CertificateExpiry('revoked-soon', $now - 335 * $day, $now + 5 * $day, true),
	];
	$due = array_column($notifier->due($settings, $certs, $now), 'name');
	checkDispatch($due === ['long-soon', 'short-due', 'expired', 'revoked-soon'], 'Due certificates: ' . implode(',', $due));
	checkDispatch(array_column($notifier->due(new CertificateExpirySettings(true, true, 30), $certs, $now), 'name') === ['long-soon', 'short-due',
		'expired'], 'Revoked ones can be ignored');
	checkDispatch($notifier->due(new CertificateExpirySettings(false, false, 30), $certs, $now) === [], 'Disabled');
	checkDispatch(array_column($notifier->due(new CertificateExpirySettings(true, false, 10), $certs, $now), 'name') === ['short-due', 'expired',
		'revoked-soon'], 'A smaller threshold narrows the window');
	$announced = $notifier->run($settings, $certs, $now);
	checkDispatch(count($announced) === 4 && $announced[2] === ['name' => 'expired', 'days' => -3], 'Announced');
	$dispatcher->flush();
	checkDispatch(str_contains($smtp->data, 'expired') || str_contains($smtp->data, 'Certificate'), 'The notice reached the mail channel');
	$certNotices = (new NoticeInbox($queueDir . '/inbox', $clock))->list();
	checkDispatch(count($certNotices) === 4 && array_all($certNotices, static fn(array $row): bool => $row['source'] === 'certificates')
		&& count(array_filter($certNotices, static fn(array $row): bool => $row['severity'] === 'critical')) === 1, 'The announced certificates are in the inbox as well');
	$evil = new CertificateExpiry("a\r\nBcc: evil@x.test", $now - 335 * $day, $now + 1 * $day);
	$notifier->run($settings, [$evil], $now);
	$dispatcher->flush();
	checkDispatch(!preg_match('/^Bcc:/mi', explode("\r\n\r\n", $smtp->data, 2)[0]) && str_contains($smtp->data, 'Certificate expires soon'),
		'A certificate name cannot inject a header');
} finally {
	removeTree($queueDir);
}

// Console bell: argv vectors and read-back.
$calls = [];
$state = '0';
$bellFacts = new FakeSystemFacts(['kern.vt.enable_bell' => 0]);
$fake = static function (array $argv) use (&$calls, &$state, $bellFacts): CommandOutput {
	$calls[] = $argv;
	$state = substr($argv[1], -1);
	$bellFacts->values['kern.vt.enable_bell'] = (int)$state;
	return new CommandOutput(0, '');
};
(new ConsoleBell($fake, $bellFacts))->apply(true);
checkDispatch($calls === [['/sbin/sysctl', 'kern.vt.enable_bell=1']] && $state === '1' && $bellFacts->asked === ['kern.vt.enable_bell'], 'Bell on');
(new ConsoleBell($fake, $bellFacts))->apply(false);
checkDispatch($state === '0', 'Bell off');
try {
	(new ConsoleBell(static fn(array $argv): CommandOutput => new CommandOutput(1, ''), new FakeSystemFacts(['kern.vt.enable_bell' => 1])))->apply(true);
	throw new RuntimeException('An unconfirmed bell change was accepted.');
} catch (RuntimeException $error) {
	checkDispatch(str_contains($error->getMessage(), 'Could not confirm'), 'Unconfirmed change');
}
try {
	(new ConsoleBell(static fn(array $argv): CommandOutput => new CommandOutput(0, ''), new FakeSystemFacts()))->apply(true);
	throw new RuntimeException('An unconfirmed bell change was accepted.');
} catch (RuntimeException $error) {
	checkDispatch(str_contains($error->getMessage(), 'Could not confirm'), 'Unconfirmed change');
}

// The saved expiry settings take effect through the daily cron job.
$local = dirname(__DIR__) . '/src/usr/local/';
if (!str_contains((string)file_get_contents($local . 'etc/cron.d/freesense-notice'), "root /usr/local/sbin/freesense-notice certificates\n")
	|| !str_contains((string)file_get_contents($local . 'sbin/freesense-notice'), '(new CertificateExpiryNotifier($dispatcher))->run(CertificateExpirySettings::read($document),')) {
	throw new RuntimeException('The certificate expiry notice is not scheduled.');
}

echo "Notification dispatch: queue, suppression, retries, spool limits, tester throttle, certificate window and console bell passed.\n";
