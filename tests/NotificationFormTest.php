<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\System\NotificationForm;
use FreeSense\Http\PageCatalog;
use FreeSense\Notifications\Https\HttpsPoster;
use FreeSense\Notifications\Https\HttpsResponse;
use FreeSense\Notifications\NotificationTester;
use FreeSense\Notifications\NotifierFactory;
use FreeSense\Notifications\TestThrottle;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/FakeSmtpServer.php';
require __DIR__ . '/FakeHttpsTransport.php';

function checkForm(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

const PASSWORD = 'S3cret-pass';
const TOKEN = '123456789:ABCdef_ghiJKL';
const HOOK = 'https://hooks.lab.test/services/T000/B000/s3cr3tTokenValue';

$fixture = '<?xml version="1.0"?><freesense><version>24.5</version>'
	. '<system><hostname>edge</hostname><domain>lab.test</domain><timezone>Europe/Berlin</timezone></system>'
	. '<interfaces><lan><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>'
	. '<notifications><smtp><ipaddress>mail.lab.test</ipaddress><port>587</port><starttls/><notifyemailaddress>ops@lab.test</notifyemailaddress>'
	. '<username>mailer</username><password>' . PASSWORD . '</password></smtp>'
	. '<telegram><enabled/><api>' . TOKEN . '</api><chatid>-100123</chatid></telegram>'
	. '<slack><enabled>false</enabled><api>xoxb-1</api><channel>alerts</channel></slack></notifications></freesense>';

$read = static function (array $server, array $schema, array $body): array {
	return FormInput::read($server + ['CONTENT_TYPE' => 'application/json'], $schema, json_encode($body, JSON_THROW_ON_ERROR));
};

function body(array $override = []): array {
	return $override + ['cert_enable_notify' => true, 'revoked_cert_ignore_notify' => false, 'certexpiredays' => 27, 'disable_smtp' => false,
		'smtpipaddress' => 'mail.lab.test', 'smtpport' => 587, 'smtptimeout' => 20, 'smtpsecurity' => 'starttls', 'sslvalidate' => true,
		'smtpfromaddress' => '', 'smtpnotifyemailaddress' => 'ops@lab.test', 'smtpusername' => 'mailer', 'smtpauthmech' => 'PLAIN',
		'consolebell' => true, 'disablebeep' => false, 'enable_telegram' => true, 'chatid' => '-100123', 'enable_webhook' => false, 'webhook_allow_private' => false];
}

// Descriptors: explicit required flags, the three secrets are sensitive and optional, the registered paths are under the page.
$save = NotificationForm::Save->schema();
foreach (['smtppassword', 'api', 'webhookurl'] as $secret) {
	checkForm(($save['fields'][$secret]['sensitive'] ?? false) === true && $save['fields'][$secret]['required'] === false, "$secret is a sensitive optional field");
}
foreach ($save['fields'] as $name => $spec) {
	checkForm(is_bool($spec['required']), "$name declares required");
	if (!in_array($name, ['smtppassword', 'api', 'webhookurl'], true)) checkForm(!isset($spec['sensitive']), "$name is not sensitive");
}
checkForm(array_keys($save['fields'])[0] === 'revision' && $save['method'] === 'PUT' && $save['path'] === '/api/v1/system/advanced/notifications', 'Save descriptor');
$paths = [];
foreach (NotificationForm::cases() as $case) {
	$schema = $case->schema();
	checkForm(!isset($paths[$case->path()]) && str_starts_with($case->path(), '/api/v1/system/advanced/notifications')
		&& $case->permission() === ApiPermission::EditAdvancedNotifications
		&& $schema['maxRequestBytes'] === FormInput::limits($schema)[0], 'Registration of ' . $case->value);
	$paths[$case->path()] = true;
	if ($case !== NotificationForm::Save) checkForm($schema['fields'] === [] && $case->channel() !== null, 'A test command takes no input');
}
checkForm(array_keys($paths) === ['/api/v1/system/advanced/notifications', '/api/v1/system/advanced/notifications/test/email',
	'/api/v1/system/advanced/notifications/test/telegram', '/api/v1/system/advanced/notifications/test/webhook'], 'Paths');

// Wire validation: bounds, enums, formats, unexpected and missing fields; each error names its field.
$accept = $read([], $save, body(['revision' => str_repeat('a', 64)]));
checkForm(!array_key_exists('smtppassword', $accept), 'Secrets stay absent when omitted');
$accept = $read([], $save, body(['revision' => str_repeat('a', 64), 'smtppassword' => 'x', 'api' => 'k:k', 'webhookurl' => '']));
checkForm($accept['smtppassword'] === 'x' && $accept['webhookurl'] === '', 'Secrets pass through when given');
$rejects = [
	['smtpport', ['smtpport' => 0]], ['smtpport', ['smtpport' => 65536]], ['smtpport', ['smtpport' => '587']], ['smtptimeout', ['smtptimeout' => 0]],
		['smtptimeout', ['smtptimeout' => 301]],
	['certexpiredays', ['certexpiredays' => 0]], ['certexpiredays', ['certexpiredays' => 3651]], ['certexpiredays', ['certexpiredays' => 1.5]],
	['smtpsecurity', ['smtpsecurity' => 'tls']], ['smtpauthmech', ['smtpauthmech' => 'CRAM-MD5']], ['smtpipaddress', ['smtpipaddress' => 'bad host']],
	['smtpipaddress', ['smtpipaddress' => str_repeat('a', 254)]], ['smtpnotifyemailaddress', ['smtpnotifyemailaddress' => 'not-an-address']],
	['smtpfromaddress', ['smtpfromaddress' => "x@lab.test\r\nBcc: y@z"]], ['smtpusername', ['smtpusername' => "mail\ner"]], ['smtpusername', ['smtpusername' => str_repeat('u', 129)]],
	['smtppassword', ['smtppassword' => str_repeat('p', 257)]], ['smtppassword', ['smtppassword' => 5]], ['api', ['api' => str_repeat('a', 129)]],
		['chatid', ['chatid' => str_repeat('1', 65)]],
	['webhookurl', ['webhookurl' => str_repeat('h', 1025)]], ['disable_smtp', ['disable_smtp' => 'yes']], ['consolebell', ['consolebell' => 1]], ['revision', ['revision' => 'abc']],
	['chatid', ['chatid' => '', 'enable_telegram' => true]],
];
foreach ($rejects as [$field, $override]) {
	try {
		$read([], $save, body($override + ['revision' => str_repeat('a', 64)]));
		throw new RuntimeException("Accepted invalid $field.");
	} catch (FormError $error) {
		checkForm($error->status === 422 && array_key_exists($field, $error->fields), "422 names $field: " . json_encode($error->fields));
	}
}
foreach ([['pushoverapikey' => 'x'], ['slack_api' => 'x'], ['enable_pushover' => true]] as $extra) {
	try {
		$read([], $save, body(['revision' => str_repeat('a', 64)] + $extra));
		throw new RuntimeException('Accepted an unregistered field.');
	} catch (FormError $error) {
		checkForm($error->status === 422 && $error->reason === 'unexpected_fields', 'Unregistered fields are refused');
	}
}
try {
	$partial = body(['revision' => str_repeat('a', 64)]);
	unset($partial['sslvalidate']);
	$read([], $save, $partial);
	throw new RuntimeException('Accepted a missing required field.');
} catch (FormError $error) {
	checkForm(array_key_exists('sslvalidate', $error->fields), 'A missing required field is named');
}
try {
	FormInput::read(['CONTENT_TYPE' => 'application/json', 'CONTENT_LENGTH' => (string)($save['maxRequestBytes'] + 1)], $save, '{}');
	throw new RuntimeException('Accepted an oversized request.');
} catch (FormError $error) {
	checkForm($error->status === 413, 'Oversized request');
}

// Store-level behaviour.
$directory = sys_get_temp_dir() . '/fs-notify-form-' . bin2hex(random_bytes(6));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$store->initialize();
	$store->save(ConfigurationImporter12::import($fixture)['xml']);
	$allow = static function (DOMDocument $document): void {
	};
	$revision = fn(): string => NotificationForm::page($store->document())['revision'];
	$xml = fn(): string => (string)file_get_contents($directory . '/config.xml');

	$response = json_encode(NotificationForm::page($store->document()));
	foreach ([PASSWORD, TOKEN, 's3cr3t', 'xoxb-1'] as $secret) checkForm(!str_contains($response, $secret), 'The page read holds no secret');

	// Save: a changed value is stored, the response carries no secret, other sections stay as they were.
	$before = $xml();
	$result = NotificationForm::Save->run($store, $read([], $save, body(['revision' => $revision(), 'certexpiredays' => 10, 'smtptimeout' => 30])), $allow, null);
	checkForm($result['certexpiredays'] === 10 && $result['smtptimeout'] === 30 && $result['smtppasswordSet'] === true && $result['apiSet'] === true, 'Saved values');
	foreach ([PASSWORD, TOKEN, 's3cr3t'] as $secret) checkForm(!str_contains(json_encode($result), $secret), 'The save response holds no secret');
	$after = $xml();
	checkForm(str_contains($after, '<password>' . PASSWORD . '</password>')
		&& str_contains($after, '<slack><enabled>false</enabled><api>xoxb-1</api><channel>alerts</channel></slack>')
		&& str_contains($after, '<interfaces><lan><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>')
			&& str_contains($after, '<timezone>Europe/Berlin</timezone>'), 'Unrelated config is untouched');
	checkForm($before !== $after, 'The save changed the configuration');

	// Saving the same values again does not change a single byte.
	$stable = $xml();
	NotificationForm::Save->run($store, $read([], $save, body(['revision' => $revision(), 'certexpiredays' => 10, 'smtptimeout' => 30])), $allow, null);
	checkForm($xml() === $stable, 'Saving again is byte-identical');

	// Validation failures: the field is named, nothing is written, no secret in the message.
	$stable = $xml();
	foreach ([['smtpnotifyemailaddress', ['smtpnotifyemailaddress' => '']], ['chatid', ['chatid' => 'a b']], ['api', ['api' => 'bad key!']],
		['smtpsecurity', ['smtpsecurity' => 'none']], ['webhookurl', ['webhookurl' => 'http://hooks.lab.test/x', 'enable_webhook' => true]],
		['webhookurl', ['webhookurl' => 'https://10.0.0.5/x']]] as [$field, $override]) {
		try {
			NotificationForm::Save->run($store, $read([], $save, body(['revision' => $revision(), 'certexpiredays' => 5] + $override)), $allow, null);
			throw new RuntimeException("Accepted $field.");
		} catch (FormError $error) {
			checkForm($error->status === 422 && array_keys($error->fields) === [$field] && $xml() === $stable, "A rejected $field is named and writes nothing");
			foreach ([PASSWORD, TOKEN] as $secret) checkForm(!str_contains($error->getMessage() . json_encode($error->fields), $secret), 'No secret in the error');
		}
	}
	// A stale revision is a 409; a refused authorization is a 403 and writes nothing.
	try {
		NotificationForm::Save->run($store, $read([], $save, body(['revision' => str_repeat('0', 64)])), $allow, null);
		throw new RuntimeException('Accepted a stale revision.');
	} catch (FormError $error) {
		checkForm($error->status === 409 && $xml() === $stable, 'Conflict');
	}
	try {
		NotificationForm::Save->run($store, $read([], $save, body(['revision' => $revision(), 'certexpiredays' => 3])), static function (): void {
			throw new FormError(403, 'forbidden', 'Access changed. Sign in again.');
		}, null);
		throw new RuntimeException('Saved without authorization.');
	} catch (FormError $error) {
		checkForm($error->status === 403 && $xml() === $stable, 'Authorization is checked under the lock');
	}

	// Secrets: replaced when given, cleared when empty; the response only reports that they are set.
	$result = NotificationForm::Save->run($store, $read([], $save,
		body(['revision' => $revision(), 'certexpiredays' => 10, 'smtptimeout' => 30, 'smtppassword' => 'N3w-pass'])), $allow, null);
	checkForm(str_contains($xml(), '<password>N3w-pass</password>') && !str_contains(json_encode($result), 'N3w-pass'), 'A new password is stored and not returned');
	$result = NotificationForm::Save->run($store, $read([], $save,
		body(['revision' => $revision(), 'certexpiredays' => 10, 'smtptimeout' => 30, 'smtppassword' => '', 'smtpusername' => ''])), $allow, null);
	checkForm(!str_contains($xml(), '<password>') && $result['smtppasswordSet'] === false, 'An empty password removes it');

	// Test commands with fake transports: results without secrets, rate limit as 429, the saved values are used.
	$store->save(ConfigurationImporter12::import($fixture)['xml']);
	$smtp = new FakeSmtpServer(['starttls' => true, 'auth' => true, 'requireTlsForAuth' => true, 'password' => PASSWORD]);
	$net = new FakeHttpsTransport(['api.telegram.org' => ['149.154.167.220']], new HttpsResponse(401, '{"description":"Unauthorized"}'));
	$tick = 1700000000;
	$clock = static function () use (&$tick): int { return $tick; };
	$tester = new NotificationTester(new NotifierFactory($smtp, new HttpsPoster($net, $net)), new TestThrottle($directory . '/notices', $clock),
		new \FreeSense\Notifications\NoticeInbox($directory . '/inbox', $clock), $clock);
	$tested = NotificationForm::TestEmail->run($store, [], $allow, $tester);
	checkForm($tested === ['ok' => true, 'message' => 'SMTP testing e-mail successfully sent'] && $smtp->mail['to'] === 'ops@lab.test'
		&& $smtp->upgrades === 1, 'Mail test used the saved settings with STARTTLS');
	try {
		NotificationForm::TestTelegram->run($store, [], $allow, $tester);
		throw new RuntimeException('The rate limit did not apply.');
	} catch (FormError $error) {
		checkForm($error->status === 429 && $error->reason === 'rate_limited', 'Rate limit is a 429');
	}
	$tick += 10;
	$tested = NotificationForm::TestTelegram->run($store, [], $allow, $tester);
	checkForm($tested['ok'] === false && str_contains($tested['message'], 'Unauthorized') && !str_contains(json_encode($tested), TOKEN),
		'A failed Telegram test is reported without the key');
	$tick += 10;
	$tested = NotificationForm::TestWebhook->run($store, [], $allow, $tester);
	checkForm($tested['ok'] === false && str_starts_with($tested['message'], 'Unable to send'), 'An unconfigured webhook test says what is missing');
	try {
		NotificationForm::TestEmail->run($store, [], static function (): void {
			throw new FormError(403, 'forbidden', 'Access changed. Sign in again.');
		}, $tester);
		throw new RuntimeException('A test ran without authorization.');
	} catch (FormError $error) {
		checkForm($error->status === 403, 'A test checks authorization before sending');
	}
	checkForm(is_dir($directory . '/notices') && (fileperms($directory . '/notices') & 0777) === 0700, 'The throttle state is private');

	// Routes: the page, its module, its read grant and its write grants, over the real router.
	$secret = str_repeat('B', 43);
	$users = ['admin' => ['page-system-advanced-notifications'], 'viewer' => ['page-system-advanced-notifications', 'user-config-readonly'],
		'plain' => ['page-system-advanced-admin']];
	$config = '<freesense format="2.0"><system><hostname>edge</hostname><domain>lab.test</domain>';
	$keys = '';
	$n = 0;
	foreach ($users as $name => $grants) {
		$config .= "<user><name>$name</name><scope>user</scope><uid>" . (2000 + $n) . '</uid><priv>page-system-restapi-keys</priv>'
			. implode('', array_map(static fn(string $g): string => "<priv>$g</priv>", $grants)) . '</user>';
		$keys .= '<apitoken><username>' . $name . '</username><id>' . sprintf('%012x', ++$n) . '</id><scopes></scopes><hash>' . hash('sha256', $secret) . '</hash></apitoken>';
	}
	$config .= '</system><restapi><enable/>' . $keys . '</restapi><notifications><smtp><ipaddress>mail.lab.test</ipaddress><password>' . PASSWORD . '</password></smtp>'
		. '<telegram><api>' . TOKEN . '</api></telegram><webhook><url>' . HOOK . '</url></webhook></notifications></freesense>';
	$store->save($config);
	$prefix = dirname(__DIR__) . '/src/usr/local';
	$router = new ManagementRouter($prefix, $directory, '', '', 0);
	$call = static function (string $method, string $uri, ?string $user = null, array $extra = []) use ($router, $secret, $users): array {
		$server = ['HTTP_HOST' => '127.0.0.1', 'REMOTE_ADDR' => '127.0.0.1', 'SERVER_PORT' => 80, 'REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri] + $extra;
		if ($user !== null) $server['HTTP_AUTHORIZATION'] = 'Bearer fsk_' . sprintf('%012x', array_search($user, array_keys($users), true) + 1) . '_' . $secret;
		return $router->dispatch($server)->packet();
	};
	$page = '/system/advanced/notifications';
	$api = '/api/v1' . $page;
	checkForm($call('GET', $page)['status'] === 200 && $call('GET', '/assets/system/notifications.js')['status'] === 200, 'The shell and the module are public');
	checkForm($call('GET', $api)['status'] === 401, 'An unauthenticated read answers 401');
	$denied = $call('GET', $api, 'plain');
	checkForm($denied['status'] === 403 && !isset($denied['body']['data']), 'A key without the grant cannot read');
	$granted = $call('GET', $api, 'admin');
	checkForm($granted['status'] === 200 && isset($granted['body']['data']['revision']) && $granted['body']['data']['smtppasswordSet'] === true
		&& $granted['body']['data']['webhookurlSet'] === true, 'The granted read');
	foreach ([PASSWORD, TOKEN, 's3cr3tTokenValue', 'hooks.lab.test/services'] as $leak) checkForm(!str_contains(json_encode($granted['body']), $leak),
		'The route response holds no secret');
	checkForm($call('GET', $api, 'viewer')['status'] === 200, 'A read-only key can read');
	checkForm($call('GET', $api . '?x=1', 'admin')['status'] === 400 && $call('POST', $api, 'admin')['status'] === 405, 'Query and method limits');
	$session = $call('GET', '/api/v1/session', 'admin')['body']['data'];
	$pages = array_column($session['pages'] ?? [], null, 'id');
	checkForm(($session['permissions']['advancedNotifications'] ?? false) === true && ($pages['system-advanced-notifications']['path'] ?? '') === $page
		&& $pages['system-advanced-notifications']['menuSection'] === 'System' && $pages['system-advanced-notifications']['menuParent'] === 'Advanced'
		&& $pages['system-advanced-notifications']['title'] === 'Notifications', 'The menu entry is System > Advanced > Notifications');
	checkForm(!isset($call('GET', '/api/v1/session', 'plain')['body']['data']['permissions']['advancedNotifications']), 'No menu flag without the grant');
	$forms = (array)$call('GET', '/api/v1/forms', 'admin')['body']['data']['operations'];
	checkForm(isset($forms['saveNotifications'], $forms['testNotificationEmail'], $forms['testNotificationTelegram'], $forms['testNotificationWebhook'])
		&& $forms['saveNotifications']['fields']['smtppassword']['sensitive'] === true, 'The operations are published to a granted key');
	$none = (array)$call('GET', '/api/v1/forms', 'plain')['body']['data']['operations'];
	checkForm(!isset($none['saveNotifications']) && !isset($none['testNotificationEmail']), 'And hidden from others');
	$command = static fn(string $name): array => ['HTTP_X_FREESENSE_COMMAND' => $name, 'HTTP_ORIGIN' => 'http://127.0.0.1:80', 'CONTENT_TYPE' => 'application/json'];
	foreach (['plain', 'viewer'] as $user) {
		foreach ([[$api, 'saveNotifications'], [$api . '/test/email', 'testNotificationEmail'], [$api . '/test/telegram', 'testNotificationTelegram'],
			[$api . '/test/webhook', 'testNotificationWebhook']] as [$uri, $name]) {
			$refused = $call('PUT', $uri, $user, $command($name));
			checkForm($refused['status'] === 403, "$user must not run $name: " . $refused['status']);
		}
	}
	checkForm($call('PUT', $api, null, $command('saveNotifications'))['status'] === 401
		&& $call('PUT', $api . '/test/smtp', 'admin', $command('x'))['status'] === 404, 'Unauthenticated and unknown commands');
	// The pinned grant name maps to both the read and the write permission.
	foreach ([ApiPermission::AdvancedNotifications, ApiPermission::EditAdvancedNotifications] as $permission) {
		checkForm($permission->permits(['page-system-advanced-notifications'], []) && !$permission->permits(['page-system-advanced-admin'], [])
			&& !$permission->permits(['page-all-readonly'], []), 'Pinned grant ' . $permission->value);
	}
	checkForm(!ApiPermission::EditAdvancedNotifications->permits(['page-system-advanced-notifications', 'user-config-readonly'], [])
		&& ApiPermission::EditAdvancedNotifications->permits(['page-system-advanced-notifications'], []), 'Read-only owner cannot write');
	checkForm(PageCatalog::standard()->match($api)?->permission() === ApiPermission::AdvancedNotifications, 'The catalogue read grant');
} finally {
	foreach (glob($directory . '/{,.}*', GLOB_BRACE) ?: [] as $entry) {
		if (is_dir($entry) && !in_array(basename($entry), ['.', '..'], true)) {
			foreach (glob($entry . '/{,.}*', GLOB_BRACE) ?: [] as $inner) is_file($inner) && unlink($inner);
			@rmdir($entry);
		} elseif (is_file($entry)) {
			unlink($entry);
		}
	}
	@rmdir($directory);
}

echo "Notification commands: descriptors, wire validation, validate-before-write, write-only secrets, tests with fake transports, throttle and route grants passed.\n";
