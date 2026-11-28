<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Notifications\Notice;
use FreeSense\Notifications\Severity;
use FreeSense\Notifications\Smtp\SmtpAddress;
use FreeSense\Notifications\Smtp\SmtpClient;
use FreeSense\Notifications\Smtp\SmtpFailure;
use FreeSense\Notifications\Smtp\SmtpMessage;
use FreeSense\Notifications\Smtp\SmtpNotifier;
use FreeSense\Notifications\Smtp\SmtpSecurity;
use FreeSense\Notifications\Smtp\SmtpSettings;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/FakeSmtpServer.php';

function checkSmtp(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

function settings(SmtpSecurity $security = SmtpSecurity::None, string $host = 'mail.lab.test', string $user = '', string $password = '', string $mechanism = 'PLAIN',
	bool $validate = true, ?int $timeout = null): SmtpSettings {
	return new SmtpSettings(false, $host, null, $timeout, $security, $validate, '', 'ops@lab.test', $user, $password, $mechanism);
}

function message(string $body = 'Gateway WAN is down.', string $subject = 'edge.lab.test - Alert'): SmtpMessage {
	return SmtpMessage::create('freesense@edge.lab.test', 'ops@lab.test', $subject, $body, new DateTimeImmutable('2026-11-24 10:00:00 UTC'), 'abcdef0123456789@edge.lab.test');
}

function failure(callable $call): SmtpFailure {
	try {
		$call();
	} catch (SmtpFailure $failure) {
		return $failure;
	}
	throw new RuntimeException('Expected an SMTP failure.');
}

// Plain delivery to this machine: greeting, EHLO, MAIL, RCPT, DATA, QUIT in order; dot-stuffing; the message arrives intact.
$server = new FakeSmtpServer();
(new SmtpClient($server, 'edge.lab.test'))->send(settings(SmtpSecurity::None, 'localhost'), message("first line\n.dot line\n..two dots\nlast"));
checkSmtp($server->commands === ['EHLO edge.lab.test', 'MAIL FROM:<freesense@edge.lab.test>', 'RCPT TO:<ops@lab.test>', 'DATA', 'QUIT'],
	'Command order: ' . implode('|', $server->commands));
checkSmtp($server->mail === ['from' => 'freesense@edge.lab.test', 'to' => 'ops@lab.test'] && $server->closed, 'Envelope and close');
checkSmtp($server->opened[0]['port'] === 25 && $server->opened[0]['timeoutSeconds'] === 20 && $server->opened[0]['security'] === SmtpSecurity::None,
	'Default port, timeout and security');
checkSmtp(str_contains($server->data, "\r\n\r\nfirst line\r\n..dot line\r\n...two dots\r\nlast"), 'Dot-stuffed body');
checkSmtp(str_contains($server->data, "Subject: edge.lab.test - Alert\r\n") && str_contains($server->data, 'From: freesense@edge.lab.test')
	&& str_contains($server->data, 'To: ops@lab.test'), 'Headers');

// STARTTLS: advertised, upgraded, EHLO repeated, AUTH only after the upgrade, password never before it.
$server = new FakeSmtpServer(['starttls' => true, 'auth' => true, 'requireTlsForAuth' => true]);
(new SmtpClient($server, 'edge.lab.test'))->send(settings(SmtpSecurity::Starttls, 'mail.lab.test', 'mailer', 'S3cret-pass'), message());
checkSmtp($server->upgrades === 1 && $server->encrypted() && $server->opened[0]['port'] === 587 && $server->opened[0]['verify'] === true, 'STARTTLS happened with verification on');
checkSmtp(array_slice($server->commands, 0, 3) === ['EHLO edge.lab.test', 'STARTTLS', 'EHLO edge.lab.test'], 'EHLO again after STARTTLS');
checkSmtp(str_starts_with($server->commands[3], 'AUTH PLAIN ') && $server->mail !== null, 'AUTH PLAIN after the upgrade');

// Implicit TLS is requested from the transport; validation off is passed through.
$server = new FakeSmtpServer(['auth' => true]);
(new SmtpClient($server, 'edge.lab.test'))->send(settings(SmtpSecurity::Ssl, 'mail.lab.test', 'mailer', 'S3cret-pass', 'LOGIN', false, 5), message());
checkSmtp($server->opened[0]['security'] === SmtpSecurity::Ssl && $server->opened[0]['port'] === 465 && $server->opened[0]['verify'] === false
	&& $server->opened[0]['timeoutSeconds'] === 5, 'Implicit TLS parameters');
checkSmtp($server->upgrades === 0 && $server->commands[1] === 'AUTH LOGIN' && $server->mail !== null, 'AUTH LOGIN over implicit TLS');

// STARTTLS requested but not offered: nothing is sent, no fallback to plaintext.
$server = new FakeSmtpServer(['starttls' => false, 'auth' => true]);
$error = failure(fn() => (new SmtpClient($server, 'edge.lab.test'))->send(settings(SmtpSecurity::Starttls, 'mail.lab.test', 'mailer', 'S3cret-pass'), message()));
checkSmtp(str_contains($error->getMessage(), 'does not offer STARTTLS') && $server->mail === null && $server->data === '' && !$error->retry, 'STARTTLS downgrade refused');
checkSmtp(array_filter($server->commands, static fn(string $c): bool => str_starts_with($c, 'AUTH')) === [], 'No AUTH after a refused downgrade');

// A failed TLS handshake stops the session before AUTH or MAIL.
$server = new FakeSmtpServer(['starttls' => true, 'auth' => true, 'tlsFails' => true]);
$error = failure(fn() => (new SmtpClient($server, 'edge.lab.test'))->send(settings(SmtpSecurity::Starttls, 'mail.lab.test', 'mailer', 'S3cret-pass'), message()));
checkSmtp($server->mail === null && !str_contains(implode('|', $server->commands), 'AUTH') && $server->closed, 'TLS failure stops the session');

// A password is never sent over an unencrypted link to another machine, and the transport is not even opened.
$server = new FakeSmtpServer(['auth' => true]);
$error = failure(fn() => (new SmtpClient($server, 'edge.lab.test'))->send(settings(SmtpSecurity::None, 'mail.lab.test', 'mailer', 'S3cret-pass'), message()));
checkSmtp($server->opened === [] && str_contains($error->getMessage(), 'unencrypted'), 'No plaintext password to a remote server');
$server = new FakeSmtpServer(['auth' => true]);
(new SmtpClient($server, 'edge.lab.test'))->send(settings(SmtpSecurity::None, '127.0.0.1', 'mailer', 'S3cret-pass'), message());
checkSmtp($server->mail !== null && str_starts_with($server->commands[1], 'AUTH PLAIN '), 'Loopback may use a plaintext password');

// Authentication failure: clear message, no credential anywhere in it, no retry.
foreach (['PLAIN', 'LOGIN'] as $mechanism) {
	$server = new FakeSmtpServer(['starttls' => true, 'auth' => true]);
	$error = failure(fn() => (new SmtpClient($server, 'edge.lab.test'))->send(settings(SmtpSecurity::Starttls, 'mail.lab.test', 'mailer', 'wrong-Passw0rd', $mechanism), message()));
	checkSmtp(str_contains($error->getMessage(), 'user name and password') && str_contains($error->getMessage(), '535') && !$error->retry
		&& !str_contains($error->getMessage(), 'wrong-Passw0rd') && !str_contains($error->getMessage(), 'mailer') && $server->mail === null, "Auth failure $mechanism");
}
// A server that echoes the credential in its refusal cannot leak it either.
$server = new FakeSmtpServer(['starttls' => true, 'auth' => true, 'user' => 'other']);
$leak = new class($server) implements \FreeSense\Notifications\Smtp\SmtpTransport {
	public function __construct(private FakeSmtpServer $inner) {}
	public function open(string $host, int $port, SmtpSecurity $security, bool $verify, int $timeoutSeconds): \FreeSense\Notifications\Smtp\SmtpConnection {
		return new class($this->inner->open($host, $port, $security, $verify, $timeoutSeconds)) implements \FreeSense\Notifications\Smtp\SmtpConnection {
			public function __construct(private \FreeSense\Notifications\Smtp\SmtpConnection $inner) {}
			public function readLine(): string { return str_replace('Authentication credentials invalid', 'bad login S3cret-pass for mailer', $this->inner->readLine()); }
			public function write(string $data): void { $this->inner->write($data); }
			public function upgrade(): void { $this->inner->upgrade(); }
			public function close(): void { $this->inner->close(); }
		};
	}
};
$error = failure(fn() => (new SmtpClient($leak, 'edge.lab.test'))->send(settings(SmtpSecurity::Starttls, 'mail.lab.test', 'mailer', 'S3cret-pass'), message()));
checkSmtp(!str_contains($error->getMessage(), 'S3cret-pass') && !str_contains($error->getMessage(), 'mailer')
	&& str_contains($error->getMessage(), '***'), 'Echoed credentials are redacted: ' . $error->getMessage());

// The server must offer the selected mechanism.
$server = new FakeSmtpServer(['starttls' => true]);
$error = failure(fn() => (new SmtpClient($server, 'edge.lab.test'))->send(settings(SmtpSecurity::Starttls, 'mail.lab.test', 'mailer', 'S3cret-pass'), message()));
checkSmtp(str_contains($error->getMessage(), 'does not offer PLAIN') && $server->mail === null, 'Mechanism not offered');

// Recipient and sender refusals: 5xx is final, 4xx is worth retrying.
$server = new FakeSmtpServer(['rejectRecipient' => 550]);
$error = failure(fn() => (new SmtpClient($server, 'edge.lab.test'))->send(settings(SmtpSecurity::None, 'localhost'), message()));
checkSmtp(str_contains($error->getMessage(), 'recipient') && str_contains($error->getMessage(), '550') && !$error->retry, 'Recipient refused');
$server = new FakeSmtpServer(['rejectRecipient' => 451]);
checkSmtp(failure(fn() => (new SmtpClient($server, 'edge.lab.test'))->send(settings(SmtpSecurity::None, 'localhost'), message()))->retry, 'Temporary refusal can retry');

// Garbage and over-long replies.
$server = new FakeSmtpServer(['greeting' => 'SSH-2.0-OpenSSH']);
checkSmtp(str_contains(failure(fn() => (new SmtpClient($server, 'edge.lab.test'))->send(settings(SmtpSecurity::None, 'localhost'), message()))
	->getMessage(), 'not SMTP'), 'Greeting is not SMTP');
$server = new FakeSmtpServer(['extraEhloLines' => 70]);
checkSmtp(str_contains(failure(fn() => (new SmtpClient($server, 'edge.lab.test'))->send(settings(SmtpSecurity::None, 'localhost'), message()))
	->getMessage(), 'too long a reply'), 'Reply line limit');
$server = new FakeSmtpServer(['silent' => true]);
checkSmtp(failure(fn() => (new SmtpClient($server, 'edge.lab.test'))->send(settings(SmtpSecurity::None, 'localhost'), message()))->retry
	&& $server->closed, 'A silent server fails and the connection closes');
$server = new FakeSmtpServer(['refuse' => true]);
checkSmtp(failure(fn() => (new SmtpClient($server, 'edge.lab.test'))->send(settings(), message()))->retry, 'Refused connection can retry');

// The overall deadline is three times the timeout: a clock that jumps past it stops the session.
$ticks = [0.0, 0.0, 100.0, 100.0, 100.0, 100.0];
$server = new FakeSmtpServer();
$error = failure(fn() => (new SmtpClient($server, 'edge.lab.test', static function () use (&$ticks): float { return array_shift($ticks) ?? 1000.0; }))
	->send(settings(SmtpSecurity::None, 'localhost', '', '', 'PLAIN', true, 10), message()));
checkSmtp(str_contains($error->getMessage(), 'took too long') && $server->mail === null, 'Deadline');

// Injection: nothing a notice, an address or a name contains can add a command or a header.
foreach (["ops@lab.test\r\nRCPT TO:<evil@x.test>", "ops@lab.test>\r\nDATA", 'a b@lab.test', '<ops@lab.test>', 'ops@lab.test,evil@x.test',
	"ops@lab.test\n", "o\0ps@lab.test", '"x y"@lab.test', 'ops@[192.0.2.1]'] as $bad) {
	checkSmtp(!SmtpAddress::valid($bad), 'Address refused: ' . json_encode($bad));
	try {
		SmtpMessage::create('freesense@edge.lab.test', $bad, 'S', 'B', new DateTimeImmutable('@0'), 'abcdef0123456789@edge.lab.test');
		throw new RuntimeException('Accepted an unsafe recipient.');
	} catch (InvalidArgumentException) {
	}
	try {
		SmtpMessage::create($bad, 'ops@lab.test', 'S', 'B', new DateTimeImmutable('@0'), 'abcdef0123456789@edge.lab.test');
		throw new RuntimeException('Accepted an unsafe sender.');
	} catch (InvalidArgumentException) {
	}
}
foreach (["abc\r\nBcc: evil@x.test", 'abc@x', "abc\r\n@x.test", 'short@x.test'] as $badId) {
	try {
		SmtpMessage::create('freesense@edge.lab.test', 'ops@lab.test', 'S', 'B', new DateTimeImmutable('@0'), $badId);
		throw new RuntimeException('Accepted an unsafe message id.');
	} catch (InvalidArgumentException) {
	}
}
$wire = message("body\n.\nQUIT\r\nDATA", "Alert\r\nBcc: evil@x.test\nX-Evil: 1")->render();
[$head, $body] = explode("\r\n\r\n", $wire, 2);
checkSmtp(!preg_match('/^(?:Bcc|X-Evil):/mi', $head) && substr_count($head, "\r\n") === 8, 'No header injected through the subject: ' . $head);
checkSmtp(str_contains($head, 'Subject: Alert Bcc: evil@x.test X-Evil: 1'), 'Subject line breaks become spaces');
$server = new FakeSmtpServer();
(new SmtpClient($server, 'edge.lab.test'))->send(settings(SmtpSecurity::None, 'localhost'), message("one\n.\nQUIT\nDATA\n.\nMAIL FROM:<evil@x.test>"));
checkSmtp(count($server->commands) === 5 && $server->mail['from'] === 'freesense@edge.lab.test',
	'A body cannot end DATA early or smuggle commands: ' . implode('|', $server->commands));
checkSmtp(str_contains($server->data, "\r\n..\r\nQUIT") && str_contains($server->data, 'MAIL FROM:<evil@x.test>'), 'The smuggling attempt stays inside the data');

// Non-ASCII subjects become RFC 2047 words of at most 45 bytes that decode back, never splitting a character.
$subject = 'Überwachung: Gateway ausgefallen – 日本語のテキストが長い場合でも分割されます ✓ ' . str_repeat('ä', 40);
$encoded = SmtpMessage::encodeHeader($subject);
$decoded = '';
foreach (explode("\r\n ", $encoded) as $word) {
	checkSmtp(preg_match('/\A=\?UTF-8\?B\?([A-Za-z0-9+\/=]+)\?=\z/', $word, $m) === 1 && strlen((string)base64_decode($m[1], true)) <= 45, 'Encoded word shape');
	$piece = (string)base64_decode($m[1], true);
	checkSmtp(preg_match('//u', $piece) === 1, 'Words never split a character');
	$decoded .= $piece;
}
checkSmtp($decoded === $subject, 'Round trip of the encoded subject');
checkSmtp(SmtpMessage::encodeHeader('=?evil?') !== '=?evil?', 'A literal encoded-word marker is encoded');

// Oversized messages are refused without sending them; notices are cut at their own limits first.
$server = new FakeSmtpServer();
$error = failure(fn() => (new SmtpClient($server, 'edge.lab.test'))->send(settings(SmtpSecurity::None, 'localhost'), message(str_repeat('x', 300000))));
checkSmtp(str_contains($error->getMessage(), 'too large') && $server->data === '', 'Oversize body refused before data');
$notice = Notice::create(Severity::Warning, str_repeat('s', 500), str_repeat("é\n", 20000), 1700000000);
checkSmtp(strlen($notice->subject) <= Notice::MAX_SUBJECT_BYTES && strlen($notice->body) <= Notice::MAX_BODY_BYTES && preg_match('//u', $notice->body) === 1, 'Notice limits');
$server = new FakeSmtpServer();
$notifier = new SmtpNotifier(settings(SmtpSecurity::None, 'localhost'), new SmtpClient($server, 'edge.lab.test'));
$result = $notifier->send($notice, 'edge.lab.test');
checkSmtp($result->ok && $server->mail['from'] === 'freesense@edge.lab.test', 'Notifier sends with the default sender');
checkSmtp(str_contains($server->data, 'Severity: Warning'), 'Severity in the body');
$odd = Notice::create(Severity::Info, "Line\r\nBreak\x00\x1b[31m", "a\x00b\r\nc\x07", 1);
checkSmtp($odd->subject === 'Line Break [31m' || $odd->subject === 'Line Break [31m', 'Control characters leave the subject: ' . json_encode($odd->subject));
checkSmtp($odd->body === "ab\nc", 'Control characters leave the body: ' . json_encode($odd->body));
$bad = Notice::create(Severity::Info, "bad \xff\xfe utf8", "bad \xc3\x28 body", 1);
checkSmtp(preg_match('//u', $bad->subject . $bad->body) === 1, 'Invalid UTF-8 is repaired');

// A settings object without a server or recipient does not connect.
$server = new FakeSmtpServer();
$unconfigured = new SmtpNotifier(new SmtpSettings(false, '', null, null, SmtpSecurity::None, true, '', '', '', '', 'PLAIN'), new SmtpClient($server));
$result = $unconfigured->send($notice, 'edge.lab.test');
checkSmtp(!$result->ok && !$unconfigured->configured() && $server->opened === [], 'Unconfigured mail does not connect');
// A saved from address with a display name or quotes is reported, not sent.
$bad = new SmtpNotifier(new SmtpSettings(false, 'localhost', null, null, SmtpSecurity::None, true, '"Ops Team" <ops@lab.test>', 'ops@lab.test', '',
	'', 'PLAIN'), new SmtpClient($server));
checkSmtp(!$bad->send($notice, 'edge.lab.test')->ok && $server->opened === [], 'A malformed saved sender is reported');
// A host name that cannot be an address domain still gives a valid sender.
$server = new FakeSmtpServer();
$notifier = new SmtpNotifier(settings(SmtpSecurity::None, 'localhost'), new SmtpClient($server));
checkSmtp($notifier->send($notice, 'bad host name!')->ok && $server->mail['from'] === 'freesense@localhost.localdomain', 'Fallback sender domain');

printf(
	"SMTP client: protocol order, STARTTLS and implicit TLS, AUTH PLAIN/LOGIN, downgrade and plaintext-password refusal, redaction, timeouts, injection and size limits passed.\n");
