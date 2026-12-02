<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\System\RestApiSettingsForm;
use FreeSense\System\RestApi\RestApiListenerService;
use FreeSense\System\RestApi\RestApiRuntime;
use FreeSense\System\RestApi\RestApiNetworks;
use FreeSense\System\RestApi\RestApiRequestLog;
use FreeSense\System\RestApi\RestApiSettings;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function raCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function raSection(DOMDocument $d, string $tag): string {
	return $d->saveXML((new DOMXPath($d))->query('/freesense/' . $tag)->item(0));
}
function raClean(string $dir): void {
	foreach (glob($dir . '/{,.}*', GLOB_BRACE) ?: [] as $file) {
		is_file($file) && unlink($file);
	}
	rmdir($dir);
}

// 1. Network lists: split, validity, membership (IPv4, IPv6, mapped addresses, prefix edges).
raCheck(RestApiNetworks::split(" 10.0.0.0/8,  2001:db8::/48\n192.0.2.7 ") === ['10.0.0.0/8', '2001:db8::/48', '192.0.2.7'], 'The list splits on blanks and commas.');
foreach (['10.0.0.1', '10.0.0.0/8', '::1', '2001:db8::/32', '0.0.0.0/0', '192.0.2.0/32'] as $good) {
	raCheck(RestApiNetworks::valid($good), "$good is valid.");
}
foreach (['', 'host.example', '10.0.0.0/33', '2001:db8::/129', '10.0.0.0/', '10.0.0/8', '10.0.0.0/08', '300.1.1.1', '10.0.0.0/8/8', '::g'] as $bad) {
	raCheck(!RestApiNetworks::valid($bad), "'$bad' is refused.");
}
$lan = ['192.168.1.0/24', '2001:db8::/48', '203.0.113.9'];
raCheck(RestApiNetworks::contains($lan, '192.168.1.200') && !RestApiNetworks::contains($lan, '192.168.2.1')
	&& !RestApiNetworks::contains($lan, '192.168.0.255'), 'A /24 matches its range only.');
raCheck(RestApiNetworks::contains($lan, '2001:db8:0:ffff::1') && !RestApiNetworks::contains($lan, '2001:db9::1'), 'A /48 matches its range only.');
raCheck(RestApiNetworks::contains($lan, '203.0.113.9') && !RestApiNetworks::contains($lan, '203.0.113.10'), 'A bare address matches itself.');
raCheck(RestApiNetworks::contains($lan, '::ffff:192.168.1.5'), 'An IPv4-mapped client matches an IPv4 network.');
raCheck(RestApiNetworks::contains(['10.0.0.0/9'], '10.127.255.255') && !RestApiNetworks::contains(['10.0.0.0/9'], '10.128.0.0'), 'A prefix that is not a byte boundary is exact.');
raCheck(RestApiNetworks::contains(['0.0.0.0/0'], '8.8.8.8') && !RestApiNetworks::contains($lan, 'not-an-address')
	&& !RestApiNetworks::contains([], '10.0.0.1'), 'The default prefix matches all; junk and empty lists match none.');

// 2. Settings from a pinned 1.2 configuration: the four owned elements, every other child kept.
$fixture = '<freesense format="2.0"><system><hostname>fw</hostname><user><name>admin</name><uid>0</uid><priv>page-all</priv></user></system>'
	. '<interfaces><wan><if>em0</if></wan></interfaces>'
	. '<restapi><enable/><allowhttp/><noguiapi/><allowednetworks>192.168.1.0/24 2001:db8::/48 bad-entry</allowednetworks><log_level>changes</log_level><log_days>14</log_days><log_mb>5</log_mb>'
	. '<apilistener><id>0a1b2c3d</id><enable/><address>192.0.2.1</address><port>8443</port></apilistener>'
	. '<apitoken><username>admin</username><id>000000000001</id><hash>' . str_repeat('a', 64) . '</hash></apitoken></restapi></freesense>';
$doc = ConfigurationDocument::parse($fixture);
$read = RestApiSettings::read($doc);
raCheck($read->networks === ['192.168.1.0/24', '2001:db8::/48'] && $read->logLevel === 'changes' && $read->logDays === 14
	&& $read->logMegabytes === 5, 'The pinned values are read; an invalid entry is dropped.');
$defaults = RestApiSettings::read(ConfigurationDocument::parse(
	'<freesense format="2.0"><restapi><enable/><log_level>weird</log_level><log_days>0</log_days><log_mb>9999</log_mb></restapi></freesense>'));
raCheck($defaults->networks === [] && $defaults->logLevel === 'failures' && $defaults->logDays === 30 && $defaults->logMegabytes === 10,
	'Absent or invalid values read as the pinned defaults.');
raCheck($read->allows('192.168.1.9') && !$read->allows('10.9.9.9') && $defaults->allows('10.9.9.9'), 'An empty list allows every address.');
$draft = RestApiSettings::draft($doc);
raCheck(strlen($draft['revision']) === 64 && $draft['allowednetworks'] === '192.168.1.0/24 2001:db8::/48' && $draft['log_days'] === 14,
	'The draft carries a revision and the values.');

$before = [];
foreach (['system', 'interfaces'] as $tag) {
	$before[$tag] = raSection($doc, $tag);
}
$listener = $doc->saveXML((new DOMXPath($doc))->query('/freesense/restapi/apilistener')->item(0));
$token = $doc->saveXML((new DOMXPath($doc))->query('/freesense/restapi/apitoken')->item(0));
$saved = RestApiSettings::replace($doc, $draft['revision'], ['allowednetworks' => "10.0.0.0/8, 192.0.2.7", 'log_level' => 'all', 'log_days' => 7, 'log_mb' => 50]);
raCheck($saved['allowednetworks'] === '10.0.0.0/8 192.0.2.7' && $saved['log_level'] === 'all' && $saved['revision'] !== $draft['revision'], 'Save returns the new draft.');
$reloaded = ConfigurationDocument::parse($doc->saveXML());
foreach ($before as $tag => $bytes) {
	raCheck(raSection($reloaded, $tag) === $bytes, "Section $tag stays byte identical.");
}
$xp = new DOMXPath($reloaded);
raCheck($reloaded->saveXML($xp->query('/freesense/restapi/apilistener')->item(0)) === $listener
	&& $reloaded->saveXML($xp->query('/freesense/restapi/apitoken')->item(0)) === $token, 'Listeners and tokens are untouched.');
raCheck(RestApiSettings::draft($reloaded)['allowhttp'] === false, 'A save without the switch leaves an imported value that had no effect off.');
// An imported value counts where it did in 1.2: only while the WebGUI itself ran over HTTP.
foreach (['https' => false, 'http' => true] as $protocol => $expected) {
	$imported = ConfigurationDocument::parse("<freesense format=\"2.0\"><system><webgui><protocol>$protocol</protocol></webgui></system><restapi><enable/><allowhttp/></restapi></freesense>");
	raCheck(RestApiSettings::read($imported)->allowHttp === $expected, "Imported Allow HTTP with a $protocol WebGUI.");
}
raCheck(!RestApiSettings::read(ConfigurationDocument::parse('<freesense format="2.0"><restapi><enable/></restapi></freesense>'))->allowHttp, 'Allow HTTP is off when absent.');
raCheck($xp->query('/freesense/restapi/enable')->length === 1 && $xp->query('/freesense/restapi/allowhttp')->length === 1
	&& $xp->query('/freesense/restapi/noguiapi')->length === 1, 'A save that does not send the switches keeps them.');
raCheck($xp->query('/freesense/restapi/log_level')->item(0)->textContent === 'all'
	&& $xp->query('/freesense/restapi/log_days')->item(0)->textContent === '7', 'The values are stored in the pinned elements.');
raCheck(RestApiSettings::replace($doc, $saved['revision'], ['allowednetworks' => '10.0.0.0/8 192.0.2.7', 'log_level' => 'all', 'log_days' => 7,
	'log_mb' => 50])['revision'] === $saved['revision'], 'Saving the same values changes nothing.');
$empty = RestApiSettings::replace($doc, $saved['revision'], ['allowednetworks' => '', 'log_level' => 'off', 'log_days' => 1, 'log_mb' => 500]);
raCheck($empty['allowednetworks'] === '' && $empty['log_level'] === 'off' && RestApiSettings::read($doc)->allows('8.8.8.8'), 'An empty list is stored and allows everyone.');

// 3. Refusals write nothing.
$current = RestApiSettings::draft($doc)['revision'];
$good = ['allowednetworks' => '', 'log_level' => 'failures', 'log_days' => 30, 'log_mb' => 10];
$refuse = static function (array $override, string $field, ?string $client = null) use ($doc, $current, $good): void {
	$text = $doc->saveXML();
	try {
		RestApiSettings::replace($doc, $current, $override + $good, $client);
		throw new RuntimeException("A bad $field must be refused.");
	} catch (InvalidField $error) {
		raCheck($error->field === $field && $doc->saveXML() === $text, "The $field refusal names the field and writes nothing.");
	}
};
$refuse(['allowednetworks' => '10.0.0.0/33'], 'allowednetworks');
$refuse(['allowednetworks' => 'example.com'], 'allowednetworks');
$refuse(['allowednetworks' => implode(' ', array_fill(0, 65, '10.0.0.1'))], 'allowednetworks');
$refuse(['log_level' => 'verbose'], 'log_level');
$refuse(['log_days' => 0], 'log_days');
$refuse(['log_days' => 366], 'log_days');
$refuse(['log_mb' => 0], 'log_mb');
$refuse(['log_mb' => 501], 'log_mb');
$refuse(['allowednetworks' => '10.0.0.0/8'], 'allowednetworks', '192.168.1.5');
RestApiSettings::replace($doc, $current, ['allowednetworks' => '10.0.0.0/8'] + $good, '10.1.2.3');
try {
	RestApiSettings::replace($doc, str_repeat('0', 64), $good);
	throw new RuntimeException('A stale revision must be refused.');
} catch (DomainException) {
}
$none = ConfigurationDocument::parse('<freesense format="2.0"><system/></freesense>');
$made = RestApiSettings::replace($none, RestApiSettings::draft($none)['revision'], ['enable' => true] + $good);
raCheck($made['enable'] === true && (new DOMXPath($none))->evaluate('count(/freesense/restapi/enable)') === 1.0, 'A missing section is created.');
// Console pairing marks its enable switch; reading it and saving around it keeps the mark.
$marked = ConfigurationDocument::parse('<freesense format="2.0"><restapi><enable managed="fleet"/></restapi></freesense>');
RestApiSettings::replace($marked, RestApiSettings::draft($marked)['revision'], ['enable' => true] + $good);
raCheck(RestApiSettings::read($marked)->enabled && str_contains($marked->saveXML(), '<enable managed="fleet"/>'), 'A marked switch is read and kept.');

// 4. Request log: levels, line format, size and age limits.
foreach ([['off', 'GET', 500, false], ['failures', 'GET', 200, false], ['failures', 'GET', 404, true], ['changes', 'GET', 200, false], ['changes', 'PUT', 200, true],
	['changes', 'GET', 403, true], ['all', 'GET', 200, true], ['bogus', 'GET', 500, false]] as [$level, $method, $status, $expect]) {
	raCheck(RestApiRequestLog::records($level, $method, $status) === $expect, "Level $level records $method $status: " . var_export($expect, true));
}
$line = RestApiRequestLog::line(['t' => 1700000000, 'ip' => "10.0.0.5\n", 'm' => 'GET', 'p' => '/api/v1/system/rest-api/keys?q=secret-value&page=2',
	's' => 200, 'ms' => 12, 'k' => '000000000001', 'u' => 'ops']);
raCheck(json_decode($line, true)['ip'] === '10.0.0.5' && json_decode($line, true)['p'] === '/api/v1/system/rest-api/keys' && !str_contains($line, 'secret-value')
	&& substr_count($line, "\n") === 1, 'A line has no query value and no control character.');
$logDir = sys_get_temp_dir() . '/fs20-restapi-log-' . bin2hex(random_bytes(8));
mkdir($logDir, 0700);
try {
	$file = $logDir . '/requests.log';
	$log = new RestApiRequestLog($file);
	$all = new RestApiSettings([], 'all', 1, 1);
	$entry = static fn(int $time, string $path): array => ['t' => $time, 'ip' => '10.0.0.5', 'm' => 'GET', 'p' => $path, 's' => 200, 'ms' => 1];
	$log->write(new RestApiSettings([], 'off', 1, 1), $entry(1700000000, '/api/v1/x'));
	raCheck(!is_file($file), 'Level off writes nothing.');
	$log->write($all, $entry(1700000000, '/api/v1/x'));
	raCheck(count($log->entries()) === 1, 'A recorded request is one entry.');
	$log->write($all, $entry(1700000000 + 3 * 86400, '/api/v1/y'));
	$log->prune($all, 1700000000 + 3 * 86400);
	raCheck(array_column($log->entries(), 'p') === ['/api/v1/y'], 'Entries older than the day limit are removed.');
	file_put_contents($file, str_repeat(RestApiRequestLog::line($entry(4070908800, '/' . str_repeat('p', 180))), 8000));
	$log->prune($all, 1700000000);
	$size = $log->size();
	raCheck($size <= 1048576 && $size > 700000, 'A log over its size limit is cut to about 90 percent, newest entries kept.');
	$missing = new RestApiRequestLog($logDir . '/absent/requests.log');
	$missing->write($all, $entry(1700000000, '/api/v1/x'));
	raCheck(!is_dir($logDir . '/absent'), 'A missing log directory is not created and never throws.');
} finally {
	raClean($logDir);
}

// 5. Store, form and router.
$dir = sys_get_temp_dir() . '/fs20-restapi-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
$logPath = $dir . '/requests.log';
try {
	$secret = str_repeat('R', 43);
	$users = ['reader' => ['page-system-restapi'], 'plain' => ['page-system-advanced-network']];
	$xml = '<freesense format="2.0"><system>';
	$keys = '';
	$n = 0;
	foreach ($users as $name => $grants) {
		$xml .= "<user><name>$name</name><scope>user</scope><uid>" . (2000 + $n) . '</uid><priv>page-system-restapi-keys</priv>'
			. implode('', array_map(static fn(string $g): string => "<priv>$g</priv>", $grants)) . '</user>';
		$keys .= '<apitoken><username>' . $name . '</username><id>' . sprintf('%012x', ++$n) . '</id><scopes></scopes><hash>' . hash('sha256', $secret) . '</hash></apitoken>';
	}
	$config = new ConfigurationStore($dir);
	$config->initialize();
	$config->save($xml . '</system><restapi><enable/>' . $keys . '</restapi></freesense>');
	$form = RestApiSettingsForm::Save;
	raCheck($form->permission() === ApiPermission::EditRestApiSettings && $form->path() === '/api/v1/system/rest-api/settings'
		&& $form->schema()['maxRequestBytes'] === FormInput::limits($form->schema())[0]
		&& $form->schema()['fields']['log_level']['choices'] === ['off', 'failures', 'changes', 'all'], 'The command is registered under its page.');
	$revision = static fn(): string => RestApiSettings::draft($config->document())['revision'];
	$submit = static function (array $body, ?Closure $authorize = null, ?string $client = null) use ($config, $form, $logPath, $dir): array {
		$values = FormInput::read(['CONTENT_TYPE' => 'application/json'], $form->schema(), json_encode($body, JSON_THROW_ON_ERROR));
		return $form->execute($config, $values, $authorize ?? static fn() => null, $client, new RestApiRequestLog($logPath),
			new RestApiRuntime(new RestApiListenerService($dir . '/run'), static fn() => throw new RuntimeException('No packet filter.')));
	};
	$result = $submit(['revision' => $revision(), 'allowednetworks' => '10.0.0.0/8', 'log_level' => 'changes', 'log_days' => 9, 'log_mb' => 3], null, '10.2.3.4');
	raCheck($result['log_days'] === 9 && $result['message'] === 'REST API settings saved.'
		&& RestApiSettings::read($config->document())->logLevel === 'changes', 'The command saves through the store.');
	$reject = static function (callable $run, int $status, ?string $field = null): void {
		try {
			$run();
		} catch (FormError $error) {
			raCheck($error->status === $status && ($field === null || isset($error->fields[$field])), "Unexpected refusal {$error->status}: {$error->getMessage()}");
			return;
		}
		throw new RuntimeException('Expected a refusal.');
	};
	$base = ['allowednetworks' => '', 'log_level' => 'failures', 'log_days' => 30, 'log_mb' => 10];
	$reject(fn() => $submit(['revision' => $revision(), 'allowednetworks' => 'nope'] + $base), 422, 'allowednetworks');
	$reject(fn() => $submit(['revision' => $revision(), 'allowednetworks' => '10.0.0.0/8'] + $base, null, '172.16.0.9'), 422, 'allowednetworks');
	$reject(fn() => $submit(['revision' => $revision(), 'log_level' => 'loud'] + $base), 422, 'log_level');
	$reject(fn() => $submit(['revision' => str_repeat('0', 64)] + $base), 409);
	$reject(fn() => $submit(['revision' => $revision(), 'log_days' => 500] + $base), 422, 'log_days');
	$reject(fn() => $submit(['revision' => $revision()] + array_diff_key($base, ['log_mb' => 1])), 422, 'log_mb');
	$reject(fn() => $submit(['revision' => $revision()] + $base, static fn() => throw new FormError(403, 'forbidden', 'No.')), 403);
	$submit(['revision' => $revision(), 'allowednetworks' => ''] + $base);

	// Grants: the pinned page privilege (read and write), scope area system.settings, read-only keys cannot write.
	$grant = 'page-system-restapi';
	raCheck(ApiPermission::RestApiSettings->permits([$grant], []) && ApiPermission::EditRestApiSettings->permits([$grant], [])
		&& !ApiPermission::EditRestApiSettings->permits([$grant], [], true) && !ApiPermission::EditRestApiSettings->permits([$grant, 'user-config-readonly'], [])
		&& !ApiPermission::RestApiSettings->permits(['page-system-restapi-keys'], []) && !ApiPermission::RestApiSettings->permits(['page-system-advanced-network'], [])
		&& ApiPermission::RestApiSettings->permits([$grant], ['system.settings:read']) && !ApiPermission::EditRestApiSettings->permits([$grant], ['system.settings:read'])
		&& !ApiPermission::RestApiSettings->permits([$grant], ['interfaces:read']), 'The pinned grant, scope and read-only rules govern the pages.');

	$prefix = dirname(__DIR__) . '/src/usr/local';
	$bearer = static fn(string $name): string => 'Bearer fsk_' . sprintf('%012x', array_search($name, array_keys($users), true) + 1) . '_' . $secret;
	$router = new ManagementRouter($prefix, $dir, '', '', 0, requestLog: new RestApiRequestLog($logPath),
		apiRuntime: new RestApiRuntime(new RestApiListenerService($dir . '/run'), static fn() => throw new RuntimeException('No packet filter.')));
	$call = static function (string $method, string $uri, ?string $user = null, array $extra = []) use ($router, $bearer): array {
		$server = ['HTTP_HOST' => '127.0.0.1', 'REMOTE_ADDR' => '127.0.0.1', 'SERVER_PORT' => 80, 'REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri] + $extra;
		if ($user !== null) {
			$server['HTTP_AUTHORIZATION'] = $bearer($user);
		}
		return $router->dispatch($server)->packet();
	};
	foreach (['settings', 'listeners', 'guide', 'explorer'] as $page) {
		raCheck(ManagementRoute::resolve("/system/rest-api/$page") === ManagementRoute::Shell
			&& ManagementRoute::resolve("/api/v1/system/rest-api/$page") === ManagementRoute::CatalogData
			&& ManagementRoute::resolve("/assets/system/rest-api-$page.js") === ManagementRoute::CatalogAsset, "The $page page resolves through the catalogue.");
		raCheck($call('GET', "/assets/system/rest-api-$page.js")['status'] === 200, "The $page module is served without a credential.");
		raCheck($call('GET', "/api/v1/system/rest-api/$page")['status'] === 401, "An unauthenticated read of $page answers 401.");
		// 'plain' holds "REST API access", which in 1.2 also opens the guide and explorer (system_restapi_explorer.php).
		raCheck(($call('GET', "/api/v1/system/rest-api/$page", 'plain')['status'] === 403) === in_array($page, ['settings', 'listeners'], true), "The grant of $page is wrong.");
	}
	$settings = $call('GET', '/api/v1/system/rest-api/settings', 'reader');
	raCheck($settings['status'] === 200 && isset($settings['body']['data']['revision'], $settings['body']['data']['levels'])
		&& $settings['body']['data']['log_level'] === 'failures', 'The grant reads the settings.');
	raCheck($call('GET', '/api/v1/system/rest-api/settings?x=1', 'reader')['status'] === 400, 'The read refuses a query.');
	$listeners = $call('GET', '/api/v1/system/rest-api/listeners', 'reader');
	raCheck($listeners['status'] === 200 && $listeners['body']['data']['listeners'] === [] && $listeners['body']['data']['defaults']['port'] === 8443, 'The grant reads the listeners.');
	$put = $call('PUT', $form->path(), 'plain', ['HTTP_X_FREESENSE_COMMAND' => $form->value, 'HTTP_ORIGIN' => 'http://127.0.0.1', 'CONTENT_TYPE' => 'application/json']);
	raCheck($put['status'] === 403 && !isset($put['body']['data']), 'The save answers 403 without the grant.');
	raCheck(isset(ManagementRouter::systemCommands()['saveRestApiSettings'], ManagementRouter::systemCommands()['bulkDeleteSystemApiKeys'],
		ManagementRouter::systemCommands()['bulkRevokeMyApiKeys']),
		'The commands are registered with the router.');

	// Explorer: generated from the registered routes, cut to the caller's grants, no stored values.
	$explorer = $call('GET', '/api/v1/system/rest-api/explorer', 'reader');
	raCheck($explorer['status'] === 200 && is_bool($explorer['body']['data']['enabled']) && is_string($explorer['body']['data']['username']),
		'The grant reads the explorer and its current API and identity summary.');
	$paths = array_column($explorer['body']['data']['endpoints'], 'method', 'path');
	raCheck(($paths['/api/v1/system/rest-api/settings'] ?? '') === 'GET' && !isset($paths['/api/v1/system/advanced/network']),
		'The list holds the reads the caller may use and no others.');
	$byId = array_column($explorer['body']['data']['endpoints'], null, 'id');
	raCheck(isset($byId['saveRestApiSettings']) && $byId['saveRestApiSettings']['method'] === 'PUT' && $byId['saveRestApiSettings']['tryable'] === false
		&& in_array('log_days', array_column($byId['saveRestApiSettings']['fields'], 'name'), true), 'Commands list their fields and cannot be tried.');
	raCheck($byId['system-restapi-settings']['tryable'] === true && !isset($byId['saveAdminAccess']),
		'Reads without a query can be tried; commands outside the grants are not listed.');
	raCheck(!str_contains(json_encode($explorer['body']), str_repeat('a', 64)) && !str_contains(json_encode($explorer['body']), $secret), 'The explorer carries no credential.');

	// Source networks and the request log are enforced in the API path.
	$peer = static fn(string $address): array => ['HTTP_X_FREESENSE_PEER' => $address];
	raCheck($call('GET', '/api/v1/system/rest-api/settings', 'reader', $peer('8.8.8.8'))['status'] === 200, 'An empty list allows every address.');
	$submit(['revision' => $revision(), 'allowednetworks' => '10.0.0.0/8 2001:db8::/48', 'log_level' => 'all', 'log_days' => 30, 'log_mb' => 10], null, '10.0.0.7');
	$blocked = $call('GET', '/api/v1/system/rest-api/settings', 'reader', $peer('8.8.8.8'));
	raCheck($blocked['status'] === 403 && $blocked['body']['error']['code'] === 'network_not_allowed', 'An address outside the list is refused.');
	raCheck($call('GET', '/api/v1/system/rest-api/settings', null, $peer('8.8.8.8'))['status'] === 403, 'The refusal comes before the credential is read.');
	raCheck($call('GET', '/api/v1/system/rest-api/settings', 'reader', $peer('10.8.8.8'))['status'] === 200
		&& $call('GET', '/api/v1/system/rest-api/settings', 'reader', $peer('2001:db8:0:1::5'))['status'] === 200,
		'IPv4 and IPv6 members are allowed.');
	raCheck($call('GET', '/api/v1/system/rest-api/settings', 'reader', ['HTTP_X_FREESENSE_PEER' => 'not-an-address'])['status'] === 403, 'An unusable peer address is not trusted.');
	raCheck($call('GET', '/system/rest-api/settings')['status'] === 200, 'The page shell is not an API request and stays reachable.');
	$logged = (string)file_get_contents($logPath);
	raCheck(str_contains($logged, '"ip":"8.8.8.8","m":"GET","p":"/api/v1/system/rest-api/settings","s":403') && !str_contains($logged, 'x=1')
		&& !str_contains($logged, $secret), 'Requests are logged without query values or credentials.');
	raCheck(!str_contains($logged, "/assets/") && !str_contains($logged, '"p":"/system/rest-api/settings"'), 'Only API requests are logged.');
	$submit(['revision' => $revision(), 'allowednetworks' => '', 'log_level' => 'failures', 'log_days' => 30, 'log_mb' => 10]);
	$size = filesize($logPath);
	raCheck($call('GET', '/api/v1/system/rest-api/settings', 'reader')['status'] === 200 && filesize($logPath) === $size, 'At level failures a successful read is not logged.');
	raCheck($call('GET', '/api/v1/system/rest-api/nothing', 'reader')['status'] === 404 && filesize($logPath) > $size, 'At level failures a failed request is logged.');
} finally {
	raClean($dir);
}
echo "REST API settings checks passed.\n";
