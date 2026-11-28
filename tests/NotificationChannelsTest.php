<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Notifications\Https\HttpsFailure;
use FreeSense\Notifications\Https\HttpsPoster;
use FreeSense\Notifications\Https\HttpsResponse;
use FreeSense\Notifications\Notice;
use FreeSense\Notifications\Severity;
use FreeSense\Notifications\Https\TargetPolicy;
use FreeSense\Notifications\Channels\TelegramNotifier;
use FreeSense\Notifications\Channels\TelegramSettings;
use FreeSense\Notifications\Channels\WebhookNotifier;
use FreeSense\Notifications\Channels\WebhookSettings;
use FreeSense\Notifications\Channels\WebhookUrl;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/FakeHttpsTransport.php';

function checkChannel(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

function notice(): Notice {
	return Notice::create(Severity::Critical, 'Gateway down', "WAN_DHCP is unreachable.\nSecond line.", 1700000000);
}

function poster(FakeHttpsTransport $fake): HttpsPoster {
	return new HttpsPoster($fake, $fake);
}

const TOKEN = '123456789:ABCdef_ghiJKLmno-PQRstu';
const HOOK = 'https://hooks.lab.test/services/T000/B000/s3cr3tTokenValue?x=1';

// Target policy: every local, private and reserved range is refused; public space and documentation ranges pass.
foreach (['127.0.0.1', '127.255.255.254', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.0.9', '169.254.169.254', '100.64.0.1', '198.18.0.1', '192.0.0.8',
	'0.0.0.0', '224.0.0.1', '255.255.255.255', '240.0.0.1', '::1', '::', 'fe80::1', 'fc00::1', 'fd12:3456::1', 'ff02::1', 'fec0::1',
	'::ffff:10.0.0.1', '::ffff:127.0.0.1', '64:ff9b::7f00:1', 'not-an-ip', ''] as $address) {
	checkChannel(TargetPolicy::refuses($address, false), "Refused by default: $address");
}
foreach (['8.8.8.8', '203.0.113.5', '192.0.2.10', '172.15.0.1', '172.32.0.1', '2001:db8::1', '2606:4700::1111', '::ffff:8.8.8.8', '100.63.255.255'] as $address) {
	checkChannel(!TargetPolicy::refuses($address, false), "Allowed: $address");
}
foreach (['10.1.2.3', '127.0.0.1', '::1', 'fe80::1', 'fc00::1', '192.168.1.1', '::ffff:10.0.0.1'] as $address) {
	checkChannel(!TargetPolicy::refuses($address, true), "Allowed when private targets are allowed: $address");
}
foreach (['0.0.0.0', '224.0.0.1', '255.255.255.255', '::', 'ff02::1', 'bogus'] as $address) {
	checkChannel(TargetPolicy::refuses($address, true), "Never allowed: $address");
}

// URL rules.
$url = WebhookUrl::parse(HOOK);
checkChannel($url->host === 'hooks.lab.test' && $url->port === 443 && $url->target === '/services/T000/B000/s3cr3tTokenValue?x=1' && !$url->literal, 'URL parts');
checkChannel($url->describe() === 'hooks.lab.test' && !str_contains($url->describe(), 's3cr3t'), 'Only the host is described');
checkChannel(WebhookUrl::parse('HTTPS://Hooks.Lab.Test:8443')->describe() === 'hooks.lab.test:8443'
	&& WebhookUrl::parse('https://hooks.lab.test')->target === '/', 'Port and empty path');
checkChannel(WebhookUrl::parse('https://[2001:db8::5]/x')->host === '2001:db8::5' && WebhookUrl::parse('https://203.0.113.5/x')->literal, 'Literal hosts');
foreach (['', 'http://hooks.lab.test/x', 'ftp://hooks.lab.test/x', 'hooks.lab.test/x', '//hooks.lab.test/x', 'https://', 'https:///x', 'https://user@hooks.lab.test/x',
	'https://user:pw@hooks.lab.test/x', 'https://hooks.lab.test/x#frag', 'https://hooks.lab.test/a b', "https://hooks.lab.test/x\r\nHost: evil", "https://hooks.lab.test/x\n",
	'https://hooks.lab.test:0/x', 'https://hooks.lab.test:70000/x', 'https://localhost/x', 'https://intranet/x', 'https://hooks.lab.test\\@evil.test/x', 'https://exa mple.test/x',
	'https://hooks.lab.test/' . str_repeat('a', 1100), "https://hooks.lab.test/\x01", 'https://-bad.lab.test/x', 'javascript:alert(1)'] as $bad) {
	try {
		WebhookUrl::parse($bad);
		throw new RuntimeException('Accepted a bad webhook address: ' . json_encode($bad));
	} catch (InvalidArgumentException $error) {
		checkChannel(!str_contains($error->getMessage(), 'hooks.lab.test'), 'The error does not echo the address');
	}
}

// Saving: the literal private target is refused unless explicitly allowed; secrets are write-only.
$none = new WebhookSettings(false, '', false);
$fields = ['enable_webhook' => true, 'webhook_allow_private' => false, 'webhookurl' => 'https://192.168.1.50/hook'];
try {
	WebhookSettings::fromFields($fields, $none);
	throw new RuntimeException('A private literal was accepted.');
} catch (InvalidField $error) {
	checkChannel($error->field === 'webhookurl' && str_contains($error->getMessage(), 'private'), 'Private literal refused at the field');
}
checkChannel(WebhookSettings::fromFields([...$fields, 'webhook_allow_private' => true], $none)->allowPrivate, 'Allowed by the explicit switch');
try {
	WebhookSettings::fromFields(['enable_webhook' => true, 'webhook_allow_private' => false], $none);
	throw new RuntimeException('Enabled without an address.');
} catch (InvalidField $error) {
	checkChannel($error->field === 'webhookurl', 'Enabled needs an address');
}
$kept = WebhookSettings::fromFields(['enable_webhook' => true, 'webhook_allow_private' => false], new WebhookSettings(false, HOOK, false));
checkChannel($kept->url === HOOK && $kept->view()['webhookurlSet'] === true && !str_contains(json_encode($kept->view()), 's3cr3t')
	&& $kept->view()['webhookhost'] === 'hooks.lab.test', 'An omitted address is kept and never shown');
checkChannel(WebhookSettings::fromFields(['enable_webhook' => false, 'webhook_allow_private' => false, 'webhookurl' => ''], $kept)->url === '', 'An empty address clears it');

// Webhook delivery: payload, vetted address, no redirect, redaction.
$fake = new FakeHttpsTransport(['hooks.lab.test' => ['203.0.113.7']]);
$notifier = new WebhookNotifier(new WebhookSettings(true, HOOK, false), poster($fake));
$result = $notifier->send(notice(), 'edge.lab.test');
checkChannel($result->ok && count($fake->requests) === 1, 'Webhook sent');
$sent = $fake->requests[0];
$payload = json_decode($sent['request']->json, true, 8, JSON_THROW_ON_ERROR);
checkChannel($sent['address'] === '203.0.113.7' && $sent['request']->host === 'hooks.lab.test' && $sent['request']->port === 443
	&& $sent['request']->target === '/services/T000/B000/s3cr3tTokenValue?x=1' && $sent['request']->allowPrivate === false, 'The connection goes to the vetted address');
checkChannel($payload['severity'] === 'critical' && $payload['host'] === 'edge.lab.test' && $payload['subject'] === 'Gateway down'
	&& $payload['text'] === $payload['content'] && str_contains($payload['text'], 'edge.lab.test [Critical] Gateway down')
		&& $payload['time'] === '2023-11-14T22:13:20+00:00', 'Payload');

foreach ([['10.0.0.5'], ['203.0.113.7', '10.0.0.5'], ['127.0.0.1'], ['::1'], ['fe80::1'], ['fd00::5'], ['169.254.169.254'], ['::ffff:192.168.1.1']] as $addresses) {
	$fake = new FakeHttpsTransport(['hooks.lab.test' => $addresses]);
	$result = (new WebhookNotifier(new WebhookSettings(true, HOOK, false), poster($fake)))->send(notice(), 'edge.lab.test');
	checkChannel(!$result->ok && !$result->retry && $fake->requests === [] && str_contains($result->message, 'private, local or reserved')
		&& !str_contains($result->message, 's3cr3t'), 'Private resolution refused: ' . implode(',', $addresses));
}
$fake = new FakeHttpsTransport(['hooks.lab.test' => ['10.0.0.5']]);
checkChannel((new WebhookNotifier(new WebhookSettings(true, HOOK, true), poster($fake)))->send(notice(), 'edge.lab.test')->ok
	&& $fake->requests[0]['request']->allowPrivate, 'A private target works once allowed');
$fake = new FakeHttpsTransport([]);
$result = (new WebhookNotifier(new WebhookSettings(true, HOOK, false), poster($fake)))->send(notice(), 'edge.lab.test');
checkChannel(!$result->ok && $result->retry && str_contains($result->message, 'could not be resolved') && $fake->requests === [], 'Unresolvable host');
$fake = new FakeHttpsTransport([]);
checkChannel((new WebhookNotifier(new WebhookSettings(true, 'https://203.0.113.9/hook', false), poster($fake)))->send(notice(), 'edge')->ok
	&& $fake->lookups === [], 'A literal needs no lookup');
$fake = new FakeHttpsTransport([]);
checkChannel(!(new WebhookNotifier(new WebhookSettings(true, 'https://10.1.1.1/hook', false), poster($fake)))->send(notice(), 'edge')->ok
	&& $fake->requests === [], 'A private literal is refused at send time as well');

foreach ([[301, false], [302, false], [307, false], [308, false], [404, false], [429, true], [500, true], [503, true]] as [$status, $retry]) {
	$fake = new FakeHttpsTransport(['hooks.lab.test' => ['203.0.113.7']], new HttpsResponse($status, 'Location: https://evil.test/' . HOOK));
	$result = (new WebhookNotifier(new WebhookSettings(true, HOOK, false), poster($fake)))->send(notice(), 'edge.lab.test');
	checkChannel(!$result->ok && $result->retry === $retry && count($fake->requests) === 1 && !str_contains($result->message, 's3cr3t')
		&& !str_contains($result->message, 'evil'), "Status $status");
	if ($status < 400) checkChannel(str_contains($result->message, 'redirect'), 'A redirect is named, not followed');
}
$fake = new FakeHttpsTransport(['hooks.lab.test' => ['203.0.113.7']], null,
	new HttpsFailure('Could not connect to hooks.lab.test (failed for ' . HOOK . ' with s3cr3tTokenValue).', true));
$result = (new WebhookNotifier(new WebhookSettings(true, HOOK, false), poster($fake)))->send(notice(), 'edge.lab.test');
checkChannel(!$result->ok && $result->retry && !str_contains($result->message, 's3cr3tTokenValue')
	&& !str_contains($result->message, 'services/T000'), 'Transport errors are redacted: ' . $result->message);
checkChannel(!(new WebhookNotifier(new WebhookSettings(true, '', false), poster($fake)))->send(notice(), 'edge')->ok, 'No address, no request');
checkChannel(!(new WebhookNotifier(new WebhookSettings(true, 'http://hooks.lab.test/x', false), poster($fake)))->send(notice(), 'edge')->ok,
	'A stored plain http address is never used');

// Telegram: fixed host, token only in the path, validation, helpful but secret-free errors.
$fake = new FakeHttpsTransport(['api.telegram.org' => ['149.154.167.220']]);
$telegram = new TelegramNotifier(new TelegramSettings(true, TOKEN, '-1001234567890'), poster($fake));
checkChannel($telegram->send(notice(), 'edge.lab.test')->ok, 'Telegram sent');
$request = $fake->requests[0]['request'];
$body = json_decode($request->json, true, 8, JSON_THROW_ON_ERROR);
checkChannel($request->host === 'api.telegram.org' && $request->port === 443 && $request->target === '/bot' . TOKEN . '/sendMessage' && $request->allowPrivate === false
	&& $body['chat_id'] === '-1001234567890' && str_starts_with($body['text'], "edge.lab.test\n[Critical] Gateway down") && !str_contains($request->json, TOKEN), 'Telegram request');
foreach ([[401, '{"ok":false,"description":"Unauthorized"}', 'Check the API key', false], [404, '{"ok":false,"description":"Not Found"}', 'Check the API key', false],
	[400, '{"ok":false,"description":"Bad Request: chat not found"}', 'chat not found', false], [403, '{"description":"Forbidden: bot was blocked by the user"}', 'Chat ID', false],
	[429, '{"description":"Too Many Requests: retry after 5"}', 'Too Many', true], [502, 'gateway', 'HTTP 502', true],
	[400, '{"description":"bad token ' . TOKEN . ' for chat -1001234567890"}', '***', false]] as [$status, $text, $expect, $retry]) {
	$fake = new FakeHttpsTransport(['api.telegram.org' => ['149.154.167.220']], new HttpsResponse($status, $text));
	$result = (new TelegramNotifier(new TelegramSettings(true, TOKEN, '-1001234567890'), poster($fake)))->send(notice(), 'edge.lab.test');
	checkChannel(!$result->ok && $result->retry === $retry && str_contains($result->message, $expect) && !str_contains($result->message, TOKEN)
		&& !str_contains($result->message, '1001234567890') && count($fake->requests) === 1, "Telegram $status: " . $result->message);
}
$fake = new FakeHttpsTransport(['api.telegram.org' => ['10.9.9.9']]);
checkChannel(!(new TelegramNotifier(new TelegramSettings(true, TOKEN, '1'), poster($fake)))->send(notice(), 'edge')->ok && $fake->requests === [],
	'Telegram never connects to a private address');
$fake = new FakeHttpsTransport(['api.telegram.org' => ['149.154.167.220']], null, new HttpsFailure('Could not connect to api.telegram.org (' . TOKEN . ').', true));
$result = (new TelegramNotifier(new TelegramSettings(true, TOKEN, '1'), poster($fake)))->send(notice(), 'edge');
checkChannel(!str_contains($result->message, TOKEN) && $result->retry, 'Telegram transport errors are redacted');
checkChannel(!(new TelegramNotifier(new TelegramSettings(true, '', '1'), poster($fake)))->send(notice(), 'edge')->ok, 'Telegram needs a key');
$long = Notice::create(Severity::Info, 'x', str_repeat('é', 10000), 1);
$fake = new FakeHttpsTransport(['api.telegram.org' => ['149.154.167.220']]);
(new TelegramNotifier(new TelegramSettings(true, TOKEN, '1'), poster($fake)))->send($long, 'edge');
$text = json_decode($fake->requests[0]['request']->json, true)['text'];
checkChannel(strlen($text) <= 4000 && preg_match('//u', $text) === 1, 'Telegram message length');

// Telegram settings validation, as in the pinned page, plus the additive enabled checks.
$current = new TelegramSettings(false, '', '');
foreach ([['api' => 'bad token!', 'chatid' => '1', 'enable_telegram' => false, 'field' => 'api'],
	['api' => 'ok:ok', 'chatid' => 'a b', 'enable_telegram' => false, 'field' => 'chatid'],
	['api' => 'ok:ok', 'chatid' => '', 'enable_telegram' => true, 'field' => 'chatid'], ['api' => '', 'chatid' => '1', 'enable_telegram' => true, 'field' => 'api'],
	['api' => str_repeat('a', 129), 'chatid' => '1', 'enable_telegram' => false, 'field' => 'api'],
		['api' => 'ok', 'chatid' => '/x', 'enable_telegram' => false, 'field' => 'chatid']] as $case) {
	$field = $case['field'];
	unset($case['field']);
	try {
		TelegramSettings::fromFields($case, $current);
		throw new RuntimeException("Accepted invalid Telegram $field.");
	} catch (InvalidField $error) {
		checkChannel($error->field === $field, "Telegram error names $field");
	}
}
$saved = TelegramSettings::fromFields(['chatid' => '@my_channel', 'enable_telegram' => true], new TelegramSettings(false, TOKEN, '1'));
checkChannel($saved->token === TOKEN && $saved->chatId === '@my_channel' && !str_contains(json_encode($saved->view()), TOKEN)
	&& $saved->view()['apiSet'] === true, 'Omitted key kept, never shown');

printf("Notification channels: private-address policy, URL rules, redirects, payloads, redaction and Telegram/webhook validation passed.\n");
