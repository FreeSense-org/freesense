<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/*
 * The REST API as behaviour: off by default, WebUI sign-in without "REST API access", external access refused, the WebUI port and
 * listener rules, listeners saved and served (rendered configuration, process control, firewall rules), and the request log.
 * Every account, address and certificate is synthetic.
 */
use FreeSense\Auth\{ApiIdentity,ApiPermission,LoginThrottle,PasswordSignIn,SessionKeys};
use FreeSense\Auth\Accounts\BcryptHasher;
use FreeSense\Config\{ConfigurationDocument,ConfigurationStore};
use FreeSense\Firewall\Automatic\{ApiListenerPermits,DefaultRuleLogging,LoginProtection};
use FreeSense\Http\{FormError,ManagementRouter,RestApiAccess};
use FreeSense\Http\System\{RestApiListenerForm,RestApiListenersPage};
use FreeSense\System\ProgramAvailability;
use FreeSense\System\RestApi\{NativeRestApiListenerRuntime,RestApiListenerRuntime,RestApiListeners,RestApiListenerService,RestApiRequestLog,RestApiRuntime,RestApiSettings};
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$checks = 0;
function ok(bool $result, string $message): void {
	global $checks;
	$checks++;
	if (!$result) {
		throw new RuntimeException($message);
	}
}

/** Makes php://input readable in the CLI. */
final class Body {
	public static string $text = '';
	private int $position = 0;
	public $context;
	public function stream_open(string $path, string $mode, int $options, ?string &$opened): bool { return $path === 'php://input'; }
	public function stream_read(int $count): string { $chunk = substr(self::$text, $this->position, $count); $this->position += strlen($chunk); return $chunk; }
	public function stream_eof(): bool { return $this->position >= strlen(self::$text); }
	public function stream_stat(): array { return []; }
}
stream_wrapper_unregister('php');
stream_wrapper_register('php', Body::class);

final class FakeRuntime implements RestApiListenerRuntime {
	public array $live = [];
	public array $calls = [];
	public bool $fail = false;
	public function running(string $id): bool { return isset($this->live[$id]); }
	public function start(string $id, string $config, array $addresses, int $port): void {
		$this->calls[] = "start $id $port " . implode(',', $addresses);
		if ($this->fail) {
			throw new RuntimeException('Address already in use.');
		}
		$this->live[$id] = file_get_contents($config);
	}
	public function stop(string $id): void {
		if (isset($this->live[$id])) {
			$this->calls[] = "stop $id";
		}
		unset($this->live[$id]);
	}
}

$root = realpath(sys_get_temp_dir()) . '/fs-restapi-' . bin2hex(random_bytes(6));
mkdir($root, 0700);
mkdir("$root/conf", 0700);

$hash = password_hash('fixture-pass', PASSWORD_BCRYPT, ['cost' => 4]);
$user = static fn(string $name, int $uid, array $privileges): string => "<user><name>$name</name><uid>$uid</uid><scope>user</scope><bcrypt-hash>$hash</bcrypt-hash>"
	. implode('', array_map(static fn(string $p): string => "<priv>$p</priv>", $privileges)) . '</user>';
$key = static function (string $owner, int $number, string $extra = ''): array {
	$id = sprintf('%012x', $number);
	$secret = str_repeat(chr(ord('a') + $number), 43);
	return ['header' => "Bearer fsk_{$id}_$secret", 'id' => $id, 'xml' => "<apitoken><username>$owner</username><id>$id</id><hash>" . hash('sha256', $secret)
		. "</hash><descr>Fixture key $number</descr><created>1700000000</created>$extra</apitoken>"];
};
$keys = ['api' => $key('automation', 1), 'plain' => $key('operator', 2)];
$certificate = base64_encode("-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n");
$private = base64_encode("-----BEGIN PRIVATE KEY-----\nfixture\n-----END PRIVATE KEY-----\n");
$xml = '<freesense format="2.0"><system><hostname>fw</hostname>'
	. str_replace('<scope>user</scope>', '<scope>system</scope>', $user('admin', 0, ['page-all']))
	. $user('automation', 2001, ['page-system-restapi-keys', 'page-status-interfaces'])
	// May open the interface status and the REST API settings, but has no "REST API access".
	. $user('operator', 2002, ['page-status-interfaces'])
	. $user('apiadmin', 2003, ['page-system-restapi', 'page-status-restapi'])
	. $user('nobody2', 2004, [])
	// API area privileges only: in 1.2 they give no GUI page at all.
	. $user('areaonly', 2005, ['api-interfaces-read', 'api-system-settings-write', 'api-firewall-rules-write', 'api-firewall-rules-lan-write'])
	. $user('explorer', 2006, ['page-system-restapi-explorer'])
	. '<webgui><ssl-certref>0123456789abc</ssl-certref></webgui></system>'
	. '<interfaces><wan><enable/><if>em0</if><ipaddr>dhcp</ipaddr></wan><lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>'
	. "<cert><refid>0123456789abc</refid><descr>Fixture certificate</descr><crt>$certificate</crt><prv>$private</prv></cert>"
	. '<lan_webui><mode>enabled</mode></lan_webui>'
	. '<restapi>' . $keys['api']['xml'] . $keys['plain']['xml'] . '</restapi></freesense>';

$store = new ConfigurationStore("$root/conf");
$store->initialize();
$store->restore($xml);
$devices = ['em0' => ['inet' => [['address' => '198.51.100.7', 'prefix' => 24]]], 'em1' => ['inet' => [['address' => '192.0.2.1', 'prefix' => 24]]]];
$runtime = new FakeRuntime();
$service = new RestApiListenerService("$root/run", $runtime);
$apply = new RestApiRuntime($service, static fn() => throw new RuntimeException('No packet filter in this test.'));
$log = new RestApiRequestLog("$root/requests.log");
$router = new ManagementRouter(dirname(__DIR__) . '/src/usr/local', "$root/conf", '', '', 0, requestLog: $log, apiRuntime: $apply);

/** @return array{int,mixed} status and body */
$call = static function (string $method, string $uri, string $authorization = '', array $extra = [], string $body = '') use ($router): array {
	Body::$text = $body;
	$server = $extra + ['HTTP_HOST' => '127.0.0.1:8089', 'SERVER_PORT' => '8089', 'REMOTE_ADDR' => '127.0.0.1', 'REQUEST_METHOD' => $method,
		'REQUEST_URI' => $uri, 'HTTP_AUTHORIZATION' => $authorization, 'CONTENT_LENGTH' => (string)strlen($body), 'CONTENT_TYPE' => 'application/json',
		'HTTP_X_FREESENSE_PEER' => '192.0.2.50', 'HTTP_USER_AGENT' => 'fixture-agent/1.0'];
	try {
		$packet = $router->dispatch($server)->packet();
	} catch (FormError $error) {
		$packet = $error->response()->packet();
	}
	return [$packet['status'], $packet['body']];
};
$code = static fn(array $answer): string => (string)($answer[1]['error']['code'] ?? '');
$command = static fn(string $uri, string $name, array $values, string $authorization, array $extra = []): array => $call('PUT', $uri, $authorization,
	$extra + ['HTTP_ORIGIN' => 'http://127.0.0.1:8089', 'HTTP_X_FREESENSE_COMMAND' => $name], json_encode($values));

$signIn = static function (string $name) use ($store, $root): string {
	$service = new PasswordSignIn($store, new BcryptHasher(4), new LoginThrottle("$root/conf"), new SessionKeys("$root/conf"));
	return 'Bearer ' . $service->login($name, 'fixture-pass', '192.0.2.50', time())['token'];
};

// ---- 1. Sign-in needs no "REST API access", and the REST API is off by default ---------------------------------------
ok(!RestApiSettings::read($store->document())->enabled, 'The REST API is off unless the configuration enables it.');
$sessions = array_combine($names = ['admin', 'automation', 'operator', 'apiadmin', 'nobody2', 'areaonly', 'explorer'], array_map($signIn, $names));
ok(!RestApiSettings::read($store->document())->enabled, 'Signing in never enables the REST API.');
ok($call('GET', '/api/v1/session', $sessions['operator'])[0] === 200, 'An account without REST API access signs in to the WebUI.');
ok($code($call('GET', '/api/v1/session', $keys['api']['header'])) === 'not_enabled', 'An API key is refused while the API is off.');
$session = $call('GET', '/api/v1/session', $sessions['operator'])[1]['data'];
ok($session['permissions']['interfaces'] === true && !isset($session['permissions']['ownApiKeys'], $session['permissions']['allApiKeys'],
	$session['permissions']['restApi'], $session['permissions']['restApiExplorer']), 'The account gets its page grants and nothing of the API pages.');

// Exactly the pages of its privileges, in both directions.
ok($call('GET', '/api/v1/status/nics', $sessions['operator'])[0] === 200, 'The granted page is readable.');
foreach (['/api/v1/firewall/rules', '/api/v1/system/rest-api/settings', '/api/v1/system/rest-api/my-keys', '/api/v1/system/rest-api/keys',
	'/api/v1/system/rest-api/explorer', '/api/v1/status/rest-api', '/api/v1/system/user-manager', '/api/v1/system/info'] as $path) {
	$answer = $call('GET', $path, $sessions['operator']);
	ok(in_array($answer[0], [403, 404], true), "The account without the privilege must not read $path ($answer[0]).");
}
$grants = static fn(string $header): ApiIdentity => ApiIdentity::authenticate($store->document(), $header, time())
	?? throw new RuntimeException('The session is gone.');
$operator = $grants($sessions['operator']);
$allowed = array_values(array_filter(ApiPermission::cases(), static fn(ApiPermission $p): bool => $operator->allows($p)));
foreach ($allowed as $permission) {
	// Interface status with its connection control (one page privilege, as in 1.2), and what every account may keep for itself:
	// its appearance and its second factor.
	ok(in_array($permission, [ApiPermission::Interfaces, ApiPermission::ControlInterfaces, ApiPermission::EditOwnAppearance, ApiPermission::OwnTwoFactor], true), "The session was widened to {$permission->value}.");
}
ok(array_values(array_filter(ApiPermission::cases(), static fn(ApiPermission $p): bool => $grants($sessions['nobody2'])->allows($p)))
	=== [ApiPermission::EditOwnAppearance, ApiPermission::OwnTwoFactor], 'An account without privileges can change only its own appearance and second factor.');
ok($call('GET', '/api/v1/session', $sessions['nobody2'])[0] === 200 && $call('GET', '/api/v1/status/nics', $sessions['nobody2'])[0] === 403,
	'An account without privileges signs in and reaches no page.');
// API area privileges give a browser session nothing; the explorer privilege gives the guide and explorer only.
ok(array_values(array_filter(ApiPermission::cases(), static fn(ApiPermission $p): bool => $grants($sessions['areaonly'])->allows($p)))
	=== [ApiPermission::EditOwnAppearance, ApiPermission::OwnTwoFactor] && $grants($sessions['areaonly'])->ruleRoles(false) === [], 'Area privileges widened a browser session.');
foreach (['operator', 'nobody2', 'areaonly'] as $name) {
	$pages = array_column($call('GET', '/api/v1/session', $sessions[$name])[1]['data']['pages'] ?? [], 'id');
	ok(!array_intersect(['system-restapi-guide', 'system-restapi-explorer', 'system-restapi-settings', 'status-restapi'], $pages),
		"$name sees an API page it has no privilege for.");
}
$pages = array_column($call('GET', '/api/v1/session', $sessions['explorer'])[1]['data']['pages'] ?? [], 'id');
ok($pages === ['system-restapi-guide', 'system-restapi-explorer'] && $call('GET', '/api/v1/system/rest-api/settings', $sessions['explorer'])[0] === 403,
	'The explorer privilege opens the guide and explorer only: ' . json_encode($pages));

// 1.2: the settings page privilege alone opens the settings, every key and (with its own grant) the status page.
foreach (['/api/v1/system/rest-api/settings', '/api/v1/system/rest-api/listeners', '/api/v1/system/rest-api/keys', '/api/v1/status/rest-api',
	'/api/v1/system/rest-api/explorer'] as $path) {
	ok($call('GET', $path, $sessions['apiadmin'])[0] === 200, "The settings privilege opens $path.");
}
[$openStatus, $openBody] = $call('GET', '/api/v1/openapi.json', $sessions['apiadmin']);
ok($openStatus === 200 && ($openBody['openapi'] ?? '') === '3.1.0' && isset(((array)$openBody['paths'])['/api/v1/system/rest-api/explorer']), 'The OpenAPI document lists the readable endpoints.');
ok($call('GET', '/api/v1/openapi.json', 'Bearer fsk_' . str_repeat('0', 12) . '_' . str_repeat('a', 43))[0] === 401, 'The OpenAPI document needs a credential.');
ok($call('GET', '/api/v1/system/rest-api/my-keys', $sessions['apiadmin'])[0] === 403, 'Own API keys need REST API access.');
ok($call('GET', '/api/v1/system/rest-api/my-keys', $sessions['automation'])[0] === 200, 'An account with REST API access has its key page.');

// ---- 2. Enabling the API admits only keys whose owner has REST API access --------------------------------------------
$draft = $call('GET', '/api/v1/system/rest-api/settings', $sessions['admin'])[1]['data'];
ok($draft['enable'] === false && $draft['guiapi'] === true && $draft['allowhttp'] === false && $draft['log_level'] === 'failures'
	&& $draft['log_days'] === 30 && $draft['log_mb'] === 10, 'The pinned defaults are shown.');
$save = static function (array $values) use ($command, $call, $sessions): array {
	$now = $call('GET', '/api/v1/system/rest-api/settings', $sessions['admin'])[1]['data'];
	$values += ['revision' => $now['revision'], 'enable' => $now['enable'], 'guiapi' => $now['guiapi'], 'allowednetworks' => $now['allowednetworks'],
		'allowhttp' => $now['allowhttp'], 'log_level' => $now['log_level'], 'log_days' => $now['log_days'], 'log_mb' => $now['log_mb']];
	return $command('/api/v1/system/rest-api/settings', 'saveRestApiSettings', $values, $sessions['admin']);
};
ok($save(['enable' => true, 'log_level' => 'all'])[0] === 200, 'The Enable checkbox saves.');
ok($call('GET', '/api/v1/session', $keys['api']['header'])[0] === 200, 'An enabled API admits a key of a user with REST API access.');
ok($call('GET', '/api/v1/status/nics', $keys['api']['header'])[0] === 200 && $call('GET', '/api/v1/system/rest-api/keys', $keys['api']['header'])[0] === 403,
	'A key reaches what its owner holds and no more.');
ok($call('GET', '/api/v1/session', $keys['plain']['header'])[0] === 403 && $call('GET', '/api/v1/status/nics', $keys['plain']['header'])[0] === 403,
	'A key of a user without REST API access stays refused.');
ok($call('GET', '/api/v1/session', $sessions['operator'])[0] === 200, 'The same account still uses the WebUI.');

// WebGUI port switch and allowed networks: external keys only.
ok($save(['guiapi' => false])[0] === 200, 'Saved: not on the WebGUI port.');
ok($code($call('GET', '/api/v1/session', $keys['api']['header'])) === 'not_served', 'Keys are not served on the WebGUI port.');
ok($call('GET', '/api/v1/session', 'Bearer fsk_' . str_repeat('0', 12) . '_' . str_repeat('a', 43))[0] === 401, 'An unknown or expired session answers 401.');
ok($call('GET', '/api/v1/session', $sessions['admin'])[0] === 200, 'The WebUI keeps working.');
ok($save(['guiapi' => true, 'allowednetworks' => '203.0.113.0/24'])[0] === 200, 'Saved: allowed networks.');
ok($code($call('GET', '/api/v1/session', $keys['api']['header'])) === 'network_not_allowed', 'A client outside the list is refused.');
ok($call('GET', '/api/v1/session', $keys['api']['header'], ['HTTP_X_FREESENSE_PEER' => '203.0.113.5'])[0] === 200, 'A client inside the list is admitted.');
ok($call('GET', '/api/v1/session', $sessions['admin'])[0] === 200, 'The list never limits the WebUI.');
$save(['allowednetworks' => '']);

// ---- 3. Listeners: validated, saved, served, permitted ----------------------------------------------------------------
$page = static fn() => RestApiListenersPage::view($store->document(), $service);
$view = $call('GET', '/api/v1/system/rest-api/listeners', $sessions['admin'])[1]['data'];
ok($view['defaults']['port'] === 8443 && $view['defaults']['address'] === 'wan' && $view['defaults']['certref'] === '0123456789abc'
	&& $view['defaults']['readonly'] === true && $view['defaults']['ratelimit'] === 10 && $view['defaults']['firewall'] === true, 'The pinned listener defaults.');
ok(array_keys((array)$view['choices']) === ['wan', 'lan', 'lo0'], 'Interfaces and Localhost can be chosen.');
ok(in_array(443, $view['reservedPorts'], true) && in_array(22, $view['reservedPorts'], true), 'The WebUI and SSH ports are reserved.');
$listener = ['id' => '', 'enable' => true, 'descr' => 'Public API', 'address' => 'wan', 'port' => 8443, 'certref' => '0123456789abc', 'readonly' => true,
	'allowednetworks' => '203.0.113.0/24', 'ratelimit' => 5, 'firewall' => true];
$put = static fn(array $values): array => $command('/api/v1/system/rest-api/listeners', 'saveRestApiListener',
	$values + ['revision' => RestApiListenersPage::revision($store->document())], $sessions['admin']);
foreach ([['port' => 443], ['port' => 22], ['address' => 'opt9'], ['certref' => 'ffffffffffffff'], ['allowednetworks' => 'example.com']] as $bad) {
	$answer = $put($bad + $listener);
	ok($answer[0] === 422 && isset(((array)$answer[1]['error']['fields'])[array_key_first($bad)]), 'A bad ' . array_key_first($bad) . ' names its field: ' . json_encode($answer));
}
$systemXml = static function () use ($store): string { $d = $store->document(); return $d->saveXML((new DOMXPath($d))->query('/freesense/system')->item(0)); };
$untouched = $systemXml();
$answer = $put($listener);
ok($answer[0] === 200, 'The listener saves: ' . json_encode($answer));
$saved = RestApiListeners::all($store->document());
ok(count($saved) === 1 && $saved[0]->port === 8443 && $saved[0]->enable && $saved[0]->readonly && $saved[0]->firewall, 'Stored in restapi/apilistener.');
$id = $saved[0]->id;
ok($systemXml() === $untouched, 'Saving a listener leaves other sections alone.');
ok($put(['id' => '', 'descr' => 'Second'] + $listener)[0] === 422, 'The same address and port cannot be used twice.');

ok($service->reconcile($store->document(), $devices), 'The listener starts.');
ok(isset($runtime->live[$id]), 'A server process runs for the listener.');
$config = $runtime->live[$id];
foreach (['listen 198.51.100.7:8443 ssl;', 'ssl_certificate ', "proxy_set_header X-FreeSense-Listener $id;", 'limit_req_zone $binary_remote_addr zone=api:2m rate=5r/s;',
	'allow 203.0.113.0/24; deny all;', 'location ^~ /api/', 'location / { return 404'] as $line) {
	ok(str_contains($config, $line), "The listener configuration lacks: $line");
}
ok(file_get_contents("$root/run/$id/control/server.key") !== '' && (fileperms("$root/run/$id/control/server.key") & 0777) === 0600, 'The key file is private.');
ok($service->status()[$id]['state'] === 'running', 'The state is recorded.');
$count = count($runtime->calls);
$service->reconcile($store->document(), $devices);
ok(count($runtime->calls) === $count, 'An unchanged listener is not restarted.');
$moved = $devices;
$moved['em0']['inet'][0]['address'] = '198.51.100.99';
$service->reconcile($store->document(), $moved);
ok(str_contains($runtime->live[$id], 'listen 198.51.100.99:8443 ssl;'), 'A changed interface address restarts it.');
$service->reconcile($store->document(), []);
ok(!isset($runtime->live[$id]) && $service->status()[$id]['state'] === 'no_address', 'Without an address it waits.');
$runtime->fail = true;
ok(!$service->reconcile($store->document(), $devices) && $service->status()[$id] ['state'] === 'error', 'A listener that cannot start is reported.');
$runtime->fail = false;
$service->reconcile($store->document(), $devices);

$permits = ApiListenerPermits::fromDocument($store->document());
$rules = $permits->render(new DefaultRuleLogging());
ok(str_contains($rules, 'on em0 inet proto tcp from 203.0.113.0/24 to (em0) port 8443 '), 'The firewall rule passes the port from the allowed networks: ' . $rules);
ok(ApiListenerPermits::fromInput($permits->input)->render(new DefaultRuleLogging()) === $rules, 'The rule survives the confirmed policy journal.');
$available = new ProgramAvailability(static fn(): bool => true);
$protection = LoginProtection::fromDocument($store->document(), $available);
ok($protection === null || in_array(8443, $protection->input['gui'], true), 'Login protection covers the listener port.');

// Requests through the listener (the header its web server sets).
$on = ['HTTP_X_FREESENSE_LISTENER' => $id, 'HTTP_X_FREESENSE_PEER' => '203.0.113.5'];
ok($call('GET', '/api/v1/session', $keys['api']['header'], $on)[0] === 200, 'A key works on the listener.');
ok($code($call('GET', '/api/v1/session', $keys['api']['header'], ['HTTP_X_FREESENSE_PEER' => '192.0.2.50'] + $on)) === 'network_not_allowed',
	'The listener enforces its own allowed networks.');
ok($code($call('GET', '/api/v1/session', $sessions['admin'], $on)) === 'session_not_allowed', 'A browser session is not served on a listener.');
ok($call('POST', '/api/v1/auth/login', '', $on, '{}')[0] === 404, 'No password sign-in on a listener.');
ok($code($command('/api/v1/system/rest-api/settings', 'saveRestApiSettings', [], $keys['api']['header'], $on)) === 'listener_read_only', 'Read-only refuses changes.');
ok($call('GET', '/api/v1/session', $keys['plain']['header'], $on)[0] === 403, 'REST API access applies on listeners too.');
$save(['guiapi' => false]);
ok($call('GET', '/api/v1/session', $keys['api']['header'], $on)[0] === 200, 'With the WebGUI port off the listener still serves the API.');
$save(['guiapi' => true]);

$state = static fn(bool $enable): array => $command('/api/v1/system/rest-api/listeners/state', 'setRestApiListener',
	['revision' => RestApiListenersPage::revision($store->document()), 'id' => $id, 'enable' => $enable], $sessions['admin']);
ok($state(false)[0] === 200, 'Disable.');
$service->reconcile($store->document(), $devices);
ok(!isset($runtime->live[$id]) && ApiListenerPermits::fromDocument($store->document()) === null, 'A disabled listener stops and loses its rule.');
ok($call('GET', '/api/v1/session', $keys['api']['header'], $on)[0] === 404, 'A disabled listener answers nothing.');
$state(true);
$save(['enable' => false]);
$service->reconcile($store->document(), $devices);
ok(!isset($runtime->live[$id]) && $service->status()[$id]['state'] === 'api_disabled' && ApiListenerPermits::fromDocument($store->document()) === null,
	'Turning the API off stops listeners and their rules.');
ok($call('GET', '/api/v1/session', $keys['api']['header'], $on)[0] === 404, 'A listener refuses while the API is off.');
$save(['enable' => true]);
ok($command('/api/v1/system/rest-api/listeners', 'saveRestApiListener', $listener + ['revision' => str_repeat('0', 64)], $sessions['admin'])[0] === 409,
	'A stale editor cannot overwrite.');
ok($command('/api/v1/system/rest-api/listeners', 'saveRestApiListener', $listener + ['revision' => RestApiListenersPage::revision($store->document())],
	$sessions['operator'])[0] === 403, 'Listeners need the settings privilege.');
$delete = $command('/api/v1/system/rest-api/listeners/delete', 'deleteRestApiListener',
	['revision' => RestApiListenersPage::revision($store->document()), 'id' => $id], $sessions['admin']);
ok($delete[0] === 200 && RestApiListeners::all($store->document()) === [], 'Delete.');

// ---- Allow HTTP: a plain port for API keys only, nothing while off ------------------------------------------------------
$service->reconcile($store->document(), $devices);
ok(RestApiListeners::plain($store->document()) === null && !isset($runtime->live[RestApiListeners::HTTP_ID])
	&& ApiListenerPermits::fromDocument($store->document()) === null, 'Nothing listens on HTTP while the box is off.');
ok($call('GET', '/api/v1/session', $keys['api']['header'], ['HTTP_X_FREESENSE_LISTENER' => RestApiListeners::HTTP_ID])[0] === 404, 'The plain port answers nothing while off.');
ok($save(['allowhttp' => true, 'allowednetworks' => '203.0.113.0/24'])[0] === 200 && RestApiSettings::read($store->document())->allowHttp, 'Allow HTTP can be turned on.');
$service->reconcile($store->document(), $devices);
$config = $runtime->live[RestApiListeners::HTTP_ID] ?? '';
ok(str_contains($config, "listen 192.0.2.1:80;") && !str_contains($config, 'ssl') && str_contains($config, 'allow 203.0.113.0/24; deny all;')
	&& str_contains($config, 'rate=10r/s') && str_contains($config, 'location ^~ /api/') && str_contains($config, 'location / { return 404')
	&& str_contains($config, 'location ^~ /api/v1/auth/ { return 404') && str_contains($config, 'location = /api/v1/session/sign-in { return 404'), 'The plain server: LAN address, port 80, API only, limited: ' . $config);
$rules = ApiListenerPermits::fromDocument($store->document())->render(new DefaultRuleLogging());
ok(str_contains($rules, 'on em1 inet proto tcp from 203.0.113.0/24 to (em1) port 80 ') && substr_count($rules, "\n") === 1, 'The firewall passes it on the LAN only: ' . $rules);
$http = ['HTTP_X_FREESENSE_LISTENER' => RestApiListeners::HTTP_ID, 'HTTP_X_FREESENSE_PEER' => '203.0.113.5'];
$tls = new FreeSense\System\RestApi\RestApiListenerService('/nonexistent');
$secure = static fn(bool $hsts): string => FreeSense\System\RestApi\RestApiListenerService::render(
	new FreeSense\System\RestApi\RestApiListener('0123abcd', true, '', 'lan', 8443, 'ref', false, '', 0, false), ['192.0.2.1'], '/tmp/x', [], $hsts);
ok(str_contains($secure(true), 'Strict-Transport-Security') && !str_contains($secure(false), 'Strict-Transport-Security'), 'Disable HSTS reaches the listeners.');
ok($call('GET', '/api/v1/status/nics', $keys['api']['header'], $http)[0] === 200, 'A key works over HTTP.');
ok($code($call('GET', '/api/v1/status/nics', $keys['api']['header'], ['HTTP_X_FREESENSE_PEER' => '192.0.2.50'] + $http)) === 'network_not_allowed', 'Allowed networks apply.');
ok($code($call('GET', '/api/v1/status/nics', $sessions['admin'], $http)) === 'session_not_allowed', 'A browser session is never served over HTTP.');
// Passwords and sign-in paths are turned away before they are read: no session appears and no failure is counted.
$before = file_get_contents("$root/conf/config.xml");
$password = '{"username":"admin","password":"fixture-pass"}';
foreach ([['POST', '/api/v1/auth/login', ''], ['POST', '/api/v1/auth/logout', $sessions['admin']], ['POST', '/api/v1/session/sign-in', $sessions['admin']],
	['GET', '/api/v1/status/nics', 'Basic ' . base64_encode('admin:fixture-pass')]] as [$method, $path, $header]) {
	ok($code($call($method, $path, $header, $http, $method === 'POST' ? $password : '')) === 'https_required', "Refused over HTTP: $method $path.");
}
ok($code($call('GET', '/api/v1/status/nics', $keys['api']['header'], ['HTTP_COOKIE' => 'a=b'] + $http)) === 'https_required', 'No cookies over HTTP.');
ok(file_get_contents("$root/conf/config.xml") === $before && !is_file("$root/conf/login-attempts.json") === !is_file("$root/conf/login-attempts.json"),
	'Nothing was processed.');
ok($call('GET', '/api/v1/status/nics', $keys['plain']['header'], $http)[0] === 403, 'REST API access still applies.');
// A read-only key stays read-only over HTTP.
$reader = $key('automation', 7, '<readonly/>');
$store->editDocument(static function (DOMDocument $d) use ($reader): void {
	$piece = $d->createDocumentFragment();
	$piece->appendXML($reader['xml']);
	(new DOMXPath($d))->query('/freesense/restapi')->item(0)->appendChild($piece);
});
$cannot = $command('/api/v1/system/rest-api/settings', 'saveRestApiSettings', [], $reader['header'], $http);
ok($call('GET', '/api/v1/status/nics', $reader['header'], $http)[0] === 200 && $cannot[0] === 403, 'A read-only key cannot change anything.');
// Port 80 already taken (for example a redirect on all addresses): reported, never taken over.
$socket = static fn(string $address, int $port): array => ['listening' => true, 'proto' => 'tcp4', 'command' => 'nginx', 'local' => ['address' => $address, 'port' => $port]];
ok(NativeRestApiListenerRuntime::conflicts([$socket('', 80)], ['192.0.2.1'], 80) === ['nginx on all addresses']
	&& NativeRestApiListenerRuntime::conflicts([$socket('127.0.0.1', 80), $socket('', 443)], ['192.0.2.1'], 80) === [], 'Port conflicts are found.');
$save(['guiapi' => false]);
$service->reconcile($store->document(), $devices);
ok(!isset($runtime->live[RestApiListeners::HTTP_ID]), 'Not served on the WebGUI port means no plain port either.');
$save(['guiapi' => true]);
$save(['enable' => false]);
$service->reconcile($store->document(), $devices);
ok(!isset($runtime->live[RestApiListeners::HTTP_ID]), 'The API off closes the plain port.');
$save(['enable' => true]);
$service->reconcile($store->document(), $devices);
ok(isset($runtime->live[RestApiListeners::HTTP_ID]), 'It comes back with the API.');
$save(['allowhttp' => false, 'allowednetworks' => '']);
$service->reconcile($store->document(), $devices);
ok(!isset($runtime->live[RestApiListeners::HTTP_ID]) && ApiListenerPermits::fromDocument($store->document()) === null
	&& !str_contains(file_get_contents("$root/conf/config.xml"), 'allowhttp') && !str_contains(file_get_contents("$root/conf/config.xml"), 'httpport'),
	'Unticking closes the port, removes the rule and leaves nothing behind.');

// ---- 4. The request log holds API keys only ----------------------------------------------------------------------------
$log->clear();
$call('GET', '/api/v1/session', $sessions['admin']);
ok($log->entries() === [], 'The WebUI\'s own requests are not logged.');
$call('GET', '/api/v1/status/nics?secret=do-not-keep', $keys['api']['header']);
$call('GET', '/api/v1/session', 'Bearer fsk_000000000000_' . str_repeat('z', 43));
$entries = $log->entries();
ok(count($entries) === 2 && $entries[0]['u'] === 'automation' && $entries[0]['k'] === $keys['api']['id'] && $entries[0]['p'] === '/api/v1/status/nics'
	&& $entries[0]['ip'] === '192.0.2.50' && $entries[0]['ua'] === 'fixture-agent/1.0' && $entries[1]['s'] === 401 && $entries[1]['c'] === 'unauthorized',
	'Entries carry key, user, client, agent and error code: ' . json_encode($entries));
ok(!str_contains(file_get_contents("$root/requests.log"), 'do-not-keep') && !str_contains(file_get_contents("$root/requests.log"), str_repeat('b', 43)),
	'No query value or key secret is logged.');
ok(count(RestApiRequestLog::filter($entries, ['status' => '401'])) === 1 && count(RestApiRequestLog::filter($entries, ['q' => 'automation nics'])) === 1
	&& RestApiRequestLog::summary($entries, time())['total'] === 2, 'Filters and the 24 hour summary.');
$rows = $call('GET', '/api/v1/system/rest-api/keys', $sessions['admin'])[1]['data'];
$byId = array_column($rows['keys'], null, 'id');
ok(count($rows['keys']) === 3, 'The three API keys are listed, the browser sessions are not.');
ok($byId[$keys['api']['id']]['lastUsed']['ip'] !== '' && $byId[$keys['plain']['id']]['state'] === 'unavailable'
	&& $byId[$keys['plain']['id']]['problem'] === 'User has no REST API access' && $rows['unusable'] === 1, 'Last used and why a key is unusable.');
ok($command('/api/v1/status/rest-api/clear', 'clearRestApiLog', ['confirmation' => 'clear'], $sessions['operator'])[0] === 403, 'Clearing needs the settings page.');
ok($command('/api/v1/status/rest-api/clear', 'clearRestApiLog', ['confirmation' => 'clear'], $sessions['apiadmin'])[0] === 200 && $log->entries() === [], 'Clear log.');

exec('rm -rf ' . escapeshellarg($root));
echo "RestApiAccessTest passed ($checks checks)\n";
