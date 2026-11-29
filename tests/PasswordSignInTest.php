<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Password sign-in: throttling, uniform failures, session keys, revocation, configuration preservation, routes. */
use FreeSense\Auth\Accounts\{AccountDocument,BcryptHasher,PasswordHasher};
use FreeSense\Auth\{ApiIdentity,LoginThrottle,PasswordSignIn,SessionKeys,SignInRefused};
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\{FormError,ManagementRouter,SignInRoutes};

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$checks = 0;
function verify(bool $result, string $message): void {
	global $checks;
	$checks++;
	if (!$result) throw new RuntimeException($message);
}

/** Makes php://input readable in the CLI for the route checks. */
final class BodyWrapper {
	public static string $body = '';
	private int $position = 0;
	public $context;
	public function stream_open(string $path, string $mode, int $options, ?string &$opened): bool { return $path === 'php://input'; }
	public function stream_read(int $count): string { $chunk = substr(self::$body, $this->position, $count); $this->position += strlen($chunk); return $chunk; }
	public function stream_eof(): bool { return $this->position >= strlen(self::$body); }
	public function stream_stat(): array { return []; }
}
stream_wrapper_unregister('php');
stream_wrapper_register('php', BodyWrapper::class);

/** Counts verifications and the hashes they ran against. */
final class CountingHasher implements PasswordHasher {
	public array $calls = [];
	private BcryptHasher $inner;
	public function __construct() { $this->inner = new BcryptHasher(4); }
	public function hash(string $password): string { return $this->inner->hash($password); }
	public function verify(string $password, string $hash): bool { $this->calls[] = $hash; return $this->inner->verify($password, $hash); }
}

function canonical(string $xml): string { return preg_replace('~<([A-Za-z0-9_-]+)></\1>~', '<$1/>', $xml); }
function dropSessions(string $xml): string { return preg_replace('~<apitoken>(?:(?!</apitoken>).)*<session/>.*?</apitoken>~s', '', canonical($xml)); }
function thrown(Closure $fn): ?Throwable { try { $fn(); } catch (Throwable $error) { return $error; } return null; }
function refusal(Closure $fn): array {
	$error = thrown($fn);
	return $error instanceof SignInRefused ? [$error->status, $error->reason, $error->getMessage()] : [0, '', (string)$error?->getMessage()];
}

function environment(string $edit = ''): array {
	$directory = realpath(sys_get_temp_dir()) . '/fs-signin-' . bin2hex(random_bytes(6));
	mkdir($directory, 0700);
	$xml = file_get_contents(__DIR__ . '/fixtures/accounts/pinned-config.xml');
	$replacements = [
		["<restapi>\n\t\t<apitoken>", "<restapi>\n\t\t<enable></enable>\n\t\t<apitoken>"],
		["<uid>2000</uid>\n\t\t\t<priv>page-dashboard-all</priv>", "<uid>2000</uid>\n\t\t\t<priv>page-dashboard-all</priv>\n\t\t\t<priv>page-system-restapi-keys</priv>"],
	];
	foreach ($replacements as [$old, $new]) {
		verify(substr_count($xml, $old) === 1, 'The fixture anchor changed: ' . substr($old, 0, 30));
		$xml = str_replace($old, $new, $xml);
	}
	if ($edit === 'ops-disabled') $xml = str_replace('<name>ops</name>', '<name>ops</name>' . "\n\t\t\t<disabled></disabled>", $xml);
	if ($edit === 'ops-expired') $xml = str_replace('<expires></expires>', '<expires>01/01/2020</expires>', $xml);
	if ($edit === 'ops-noapi') $xml = str_replace("\n\t\t\t<priv>page-system-restapi-keys</priv>\n\t\t\t<priv>user-shell-access</priv>\n\t\t\t<cert>",
		"\n\t\t\t<priv>user-shell-access</priv>\n\t\t\t<cert>", $xml);
	file_put_contents($directory . '/config.xml', $xml);
	chmod($directory . '/config.xml', 0600);
	$store = new ConfigurationStore($directory);
	$hasher = new CountingHasher();
	$log = [];
	$service = new PasswordSignIn($store, $hasher, new LoginThrottle($directory), new SessionKeys($directory), static function (string $line) use (&$log): void { $log[] = $line; });
	return ['dir' => $directory, 'store' => $store, 'hasher' => $hasher, 'service' => $service, 'xml' => $xml, 'log' => &$log];
}
function config(array $env): string { return file_get_contents($env['dir'] . '/config.xml'); }
function settings(string $directory, array $values): void {
	file_put_contents($directory . '/login-protection.json', json_encode($values));
	chmod($directory . '/login-protection.json', 0600);
}
function sessionKeys(array $env): int {
	return (int)(new DOMXPath($env['store']->document()))->evaluate('count(/freesense/restapi/apitoken[session])');
}

const NOW = 1_800_000_000;
$GOOD = ['admin', 'fixture-admin-pass'];

// ---- Throttle -----------------------------------------------------------------------------------------------------
$env = environment();
settings($env['dir'], ['threshold' => 3, 'block' => 60, 'window' => 100, 'pass' => ['192.0.2.7', '198.51.100.0/24', '2001:db8:1::/48', 'not an address', '10.0.0.0/33']]);
$throttle = new LoginThrottle($env['dir']);
verify($throttle->settings()['pass'] === ['192.0.2.7', '198.51.100.0/24', '2001:db8:1::/48'], 'Invalid pass entries were kept.');
verify($throttle->failure('203.0.113.9', NOW) === 0 && $throttle->failure('203.0.113.9', NOW + 1) === 0, 'Blocked below the threshold.');
verify($throttle->blockedFor('203.0.113.9', NOW + 2) === 0, 'A client below the threshold is blocked.');
verify($throttle->failure('203.0.113.9', NOW + 2) === 60, 'The threshold must start the block time.');
verify($throttle->blockedFor('203.0.113.9', NOW + 2) === 60 && $throttle->blockedFor('203.0.113.9', NOW + 40) === 22, 'The block must count down.');
verify($throttle->failure('203.0.113.9', NOW + 40) === 22 && $throttle->blockedFor('203.0.113.9', NOW + 40) === 22, 'A failure while blocked must not extend the block.');
verify($throttle->blockedFor('203.0.113.9', NOW + 62) === 0, 'The block did not expire.');
verify($throttle->failure('203.0.113.9', NOW + 62) === 0 && $throttle->failure('203.0.113.9', NOW + 63) === 0
	&& $throttle->failure('203.0.113.9', NOW + 64) === 60, 'The counter must restart after a block.');
verify($throttle->blockedFor('203.0.113.10', NOW + 64) === 0, 'Another client was blocked.');
$throttle->failure('203.0.113.20', NOW); $throttle->failure('203.0.113.20', NOW + 1);
verify($throttle->failure('203.0.113.20', NOW + 150) === 0 && $throttle->blockedFor('203.0.113.20', NOW + 150) === 0, 'Failures outside the detection window were counted.');
$throttle->success('203.0.113.20', NOW + 151);
verify(!str_contains(file_get_contents($env['dir'] . '/login-attempts.json'), '203.0.113.20'), 'A success must clear the client.');
foreach (['192.0.2.7', '198.51.100.200', '2001:db8:1:ffff::5'] as $passed) {
	for ($i = 0; $i < 10; $i++) $throttle->failure($passed, NOW);
	verify($throttle->blockedFor($passed, NOW) === 0 && !str_contains(file_get_contents($env['dir'] . '/login-attempts.json'), $passed), "Pass list client $passed was counted.");
}
verify(LoginThrottle::passes('198.51.100.255', ['198.51.100.0/24']) && !LoginThrottle::passes('198.51.101.1', ['198.51.100.0/24'])
	&& LoginThrottle::passes('10.1.2.3', ['10.0.0.0/12']) && !LoginThrottle::passes('10.17.2.3', ['10.0.0.0/12'])
		&& !LoginThrottle::passes('2001:db8::1', ['192.0.2.1']), 'CIDR matching is wrong.');
verify(LoginThrottle::normalize('2001:0DB8:0:0:0:0:0:1') === '2001:db8::1' && LoginThrottle::normalize('x; DROP') === 'unknown', 'Client addresses are not normalised.');
settings($env['dir'], ['threshold' => 100, 'block' => 60, 'window' => 86400, 'pass' => []]);
for ($i = 0; $i < 600; $i++) $throttle->failure(long2ip(3_000_000_000 + $i), NOW + $i);
$state = json_decode(file_get_contents($env['dir'] . '/login-attempts.json'), true);
verify(count($state['clients']) === LoginThrottle::MAX_CLIENTS && filesize($env['dir'] . '/login-attempts.json') < 65536, 'The counter file is not bounded.');
verify((fileperms($env['dir'] . '/login-attempts.json') & 0777) === 0600 && glob($env['dir'] . '/.config-*') === [], 'The counter file is not private or left a staging file.');
settings($env['dir'], ['threshold' => 5000, 'block' => 'x', 'window' => -1, 'pass' => 'all']);
verify($throttle->settings() === ['threshold' => 30, 'block' => 120, 'window' => 1800, 'pass' => []], 'Out-of-range settings must fall back to defaults.');
unlink($env['dir'] . '/login-protection.json');
chmod($env['dir'] . '/login-attempts.json', 0644);
verify(thrown(fn() => $throttle->blockedFor('203.0.113.9', NOW)) instanceof RuntimeException, 'An unsafe counter file must not be trusted.');

// ---- Success, session key and identity -------------------------------------------------------------------------------
$env = environment();
$service = $env['service'];
$before = canonical($env['xml']);
$session = $service->login(...[...$GOOD, '192.0.2.50', NOW]);
verify(preg_match('/\Afsk_[0-9a-f]{12}_[A-Za-z0-9_-]{43}\z/', $session['token']) === 1 && $session['expires'] === NOW + SessionKeys::LIFETIME
	&& $session['idle'] === SessionKeys::IDLE, 'The session reply is malformed.');
$doc = $env['store']->document();
$identity = ApiIdentity::authenticate($doc, 'Bearer ' . $session['token'], NOW);
verify($identity !== null && $identity->username === 'admin' && $identity->localAccount && $identity->mayUseApi(), 'The session key does not resolve the user.');
verify(dropSessions(config($env)) === dropSessions($env['xml']) && substr_count(canonical(config($env)), '<session/>') === 1, 'Login changed more than one added key.');
$path = new DOMXPath($doc);
verify($path->evaluate('string(/freesense/restapi/apitoken[session]/username)') === 'admin' && $path->evaluate('boolean(/freesense/restapi/apitoken[session]/hash)')
	&& !str_contains(config($env), $session['token']) && !str_contains(config($env), explode('_', $session['token'], 3)[2]), 'The stored key record is wrong or holds the secret.');
verify(ApiIdentity::authenticate($doc, 'Bearer ' . $session['token'], NOW + SessionKeys::LIFETIME - 1) !== null
	&& ApiIdentity::authenticate($doc, 'Bearer ' . $session['token'], NOW + SessionKeys::LIFETIME) === null, 'The absolute lifetime is not enforced.');
// The grants are live: a removed privilege takes effect at once.
// The administrator override is live too: demote the account (no longer a system user, group loses page-all) and the key stops working.
$demoted = str_replace(["<scope>system</scope>\n\t\t\t<groupname>admins</groupname>", "<member>0</member>\n\t\t\t<priv>page-all</priv>"],
	["<scope>user</scope>\n\t\t\t<groupname>admins</groupname>", "<member>0</member>"], config($env), $replaced);
verify($replaced === 2, 'The fixture anchors for the demotion changed.');
$changed = new DOMDocument(); $changed->loadXML($demoted);
verify(ApiIdentity::authenticate($changed, 'Bearer ' . $session['token'], NOW)?->mayUseApi() !== true, 'A removed privilege did not apply to the session key.');

// ---- Client address behind the WebUI proxy -----------------------------------------------------------------------
verify(SignInRoutes::clientAddress(['REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FREESENSE_PEER' => '192.0.2.77']) === '192.0.2.77'
	&& SignInRoutes::clientAddress(['REMOTE_ADDR' => '::1', 'HTTP_X_FREESENSE_PEER' => '2001:db8::7']) === '2001:db8::7'
	&& SignInRoutes::clientAddress(['REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FREESENSE_PEER' => 'not-an-address']) === '127.0.0.1'
	&& SignInRoutes::clientAddress(['REMOTE_ADDR' => '198.51.100.9', 'HTTP_X_FREESENSE_PEER' => '192.0.2.77']) === '198.51.100.9'
	&& SignInRoutes::clientAddress([]) === '', 'The client address resolution is wrong.');

// ---- Idle timeout --------------------------------------------------------------------------------------------------
$keys = new SessionKeys($env['dir']);
$header = 'Bearer ' . $session['token'];
verify($keys->active($doc, $header, NOW + 100), 'A new session was idle.');
verify($keys->active($doc, $header, NOW + 1500) && $keys->active($doc, $header, NOW + 3000), 'Use must refresh the idle timeout.');
verify(!$keys->active($doc, $header, NOW + 3000 + SessionKeys::IDLE + 1) && !$keys->active($doc, $header, NOW + 3000 + SessionKeys::IDLE + 2), 'An idle session stayed valid.');
verify($keys->active($doc, 'Bearer fsk_' . str_repeat('a', 12) . '_' . str_repeat('b', 43), NOW + 99999) && $keys->active($doc, '', NOW),
	'The idle check must leave other credentials alone.');
verify(count(json_decode(file_get_contents($env['dir'] . '/session-activity.json'), true)) === 1, 'The activity file holds more than the session.');
$fresh = $service->login(...[...$GOOD, '192.0.2.50', NOW + 10]);
$one = explode('_', $fresh['token'])[1];
verify($keys->active($env['store']->document(), 'Bearer ' . $fresh['token'], NOW + 11), 'A second session must be independent.');
chmod($env['dir'] . '/session-activity.json', 0644);
verify(!$keys->active($env['store']->document(), 'Bearer ' . $fresh['token'], NOW + 12), 'An unreadable activity file must end the session.');

// ---- Uniform failures and the dummy-hash path -----------------------------------------------------------------------
$answers = [];
foreach ([
	'unknown' => ['nobody', 'fixture-admin-pass', null], 'wrong' => ['admin', 'not the password', null], 'empty' => ['admin', '', null],
	'nulbyte' => ['admin', "fixture-admin-pass\0", null], 'disabled' => ['ops', 'fixture-ops-pass', 'ops-disabled'], 'expired' => ['ops', 'fixture-ops-pass', 'ops-expired'],
	'legacy-disabled' => ['legacy', 'anything', null], 'long' => [str_repeat('a', 5000), 'x', null], 'quote' => ["x' or '1'='1", 'x', null],
] as $name => [$user, $password, $edit]) {
	$e = environment($edit ?? '');
	$hash = new CountingHasher();
	$svc = new PasswordSignIn($e['store'], $hash, new LoginThrottle($e['dir']), new SessionKeys($e['dir']));
	$answers[$name] = refusal(fn() => $svc->login($user, $password, '192.0.2.60', NOW));
	verify(count($hash->calls) === 1, "Failure $name verified " . count($hash->calls) . " times, not once.");
	verify($e['xml'] === config($e) || canonical($e['xml']) === canonical(config($e)), "Failure $name changed the configuration.");
	if ($name === 'unknown' || $name === 'long' || $name === 'quote') verify($hash->calls[0] === PasswordSignIn::DUMMY_HASH, "Failure $name did not use the dummy hash.");
	else verify($hash->calls[0] !== PasswordSignIn::DUMMY_HASH || $name === 'legacy-disabled', "Failure $name skipped the stored hash.");
}
verify(count(array_unique(array_map('json_encode', $answers))) === 1
	&& $answers['unknown'] === [401, 'invalid_credentials', 'The user name or password is incorrect.'],
	'Failures are not uniform: ' . json_encode($answers));
verify(password_verify('x', PasswordSignIn::DUMMY_HASH) === false && password_get_info(PasswordSignIn::DUMMY_HASH)['options']['cost'] === 12,
	'The dummy hash is not a cost 12 bcrypt hash.');
// As in 1.2, signing in needs no "REST API access": the session works, and an external key of the account would not.
$e = environment('ops-noapi');
$session = $e['service']->login('ops', 'fixture-ops-pass', '192.0.2.61', NOW);
$identity = ApiIdentity::authenticate($e['store']->document(), 'Bearer ' . $session['token'], NOW);
verify($identity !== null && $identity->session && $identity->served() && !$identity->mayUseApi() && sessionKeys($e) === 1,
	'A user without REST API access must get a WebUI session that is not API access.');
$e = environment('ops-disabled'); // A disabled user's right password must not open a session either.
verify(refusal(fn() => $e['service']->login('ops', 'fixture-ops-pass', '192.0.2.62', NOW))[0] === 401 && sessionKeys($e) === 0, 'A disabled user got a session.');

// ---- Throttling through the service ----------------------------------------------------------------------------------
$env = environment();
settings($env['dir'], ['threshold' => 3, 'block' => 60, 'window' => 600, 'pass' => ['192.0.2.99']]);
$service = $env['service'];
for ($i = 0; $i < 3; $i++) verify(refusal(fn() => $service->login('admin', 'bad', '192.0.2.70', NOW + $i))[0] === 401, 'Failure answer changed before the threshold.');
$verifications = count($env['hasher']->calls);
verify(refusal(fn() => $service->login('admin', 'fixture-admin-pass', '192.0.2.70', NOW + 5)) === [403, 'login_blocked',
	'Too many failed sign-in attempts. Try again later.'], 'The correct password must not pass a block.');
verify(count($env['hasher']->calls) === $verifications, 'A blocked attempt must not reach password verification.');
verify($service->login('admin', 'fixture-admin-pass', '192.0.2.71', NOW + 5)['token'] !== '', 'Another client was blocked.');
verify($service->login('admin', 'fixture-admin-pass', '192.0.2.70', NOW + 3 + 60)['token'] !== '', 'The block did not expire.');
for ($i = 0; $i < 20; $i++) verify(refusal(fn() => $service->login('admin', 'x', '192.0.2.99', NOW))[0] === 401, 'A pass-list client was blocked.');
verify($service->login('admin', 'fixture-admin-pass', '192.0.2.99', NOW)['token'] !== '', 'A pass-list client could not sign in after failures.');

// ---- Session cap, pruning and revocation paths ------------------------------------------------------------------------
$env = environment();
$service = $env['service'];
$tokens = [];
for ($i = 0; $i < 7; $i++) $tokens[] = $service->login('admin', 'fixture-admin-pass', '192.0.2.80', NOW + $i)['token'];
$doc = $env['store']->document();
verify(sessionKeys($env) === SessionKeys::MAX_PER_USER, 'The per-user session cap is not enforced.');
verify(ApiIdentity::authenticate($doc, 'Bearer ' . $tokens[0], NOW + 7) === null
	&& ApiIdentity::authenticate($doc, 'Bearer ' . $tokens[6], NOW + 7) !== null, 'The oldest session must be the one dropped.');
$api = (new DOMXPath($doc))->query('/freesense/restapi/apitoken[not(session)]')->length;
verify($api === 2, 'Session handling touched an API key.');
// Expired sessions of any user are pruned at the next login.
$later = $service->login('ops', 'fixture-ops-pass', '192.0.2.81', NOW + SessionKeys::LIFETIME + 100)['token'];
verify(sessionKeys($env) === 1, 'Expired sessions were not pruned.');
// Logout revokes the key that is used; another credential kind is not removed.
verify($service->logout('Bearer ' . $later) === true && sessionKeys($env) === 0 && !$service->logout('Bearer ' . $later), 'Logout did not remove the session key once.');
verify($service->logout('Bearer fsk_keyadmin00_' . str_repeat('a', 43)) === false && !$service->logout('garbage') && !$service->logout(''), 'Logout accepted another credential.');
$tampered = $service->login('admin', 'fixture-admin-pass', '192.0.2.82', NOW)['token'];
verify(!$service->logout(substr($tampered, 0, -1) . (str_ends_with($tampered, 'A') ? 'B' : 'A')) && sessionKeys($env) === 1, 'Logout accepted a wrong secret.');
verify(ApiIdentity::authenticate($env['store']->document(), 'Bearer ' . $tampered, NOW) !== null, 'The session was lost.');
// Password change, expiry change, disabling and deleting end the user's sessions but not the user's API keys.
$ownKey = static function (DOMDocument $doc): void {
	$path = new DOMXPath($doc);
	$key = $doc->createElement('apitoken');
	foreach (['username' => 'admin', 'id' => 'abcdef012345', 'hash' => str_repeat('0', 64)] as $n => $v) $key->appendChild($doc->createElement($n))->textContent = $v;
	$path->query('/freesense/restapi')->item(0)->appendChild($key);
};
$user = ['name' => 'admin', 'descr' => 'System Administrator', 'expires' => '', 'disabled' => false, 'keys' => ''];
$paths = [
	'password change' => static fn(AccountDocument $a) => $a->saveUser('admin', ['hash' => (new BcryptHasher(4))->hash('another pass')] + $user),
	'expiry change' => static fn(AccountDocument $a) => $a->saveUser('admin', ['expires' => '01/01/2040', 'hash' => null] + $user),
	'disable' => static fn(AccountDocument $a) => $a->saveUser('admin', ['disabled' => true, 'hash' => null] + $user),
	'delete' => static fn(AccountDocument $a) => $a->deleteUser('admin'),
];
foreach ($paths as $label => $change) {
	$env = environment();
	$token = $env['service']->login('admin', 'fixture-admin-pass', '192.0.2.83', NOW)['token'];
	$other = $env['service']->login('ops', 'fixture-ops-pass', '192.0.2.83', NOW)['token'];
	$env['store']->editDocument(function (DOMDocument $doc) use ($ownKey, $change): void { $ownKey($doc); $change(new AccountDocument($doc)); });
	$doc = $env['store']->document();
	$path = new DOMXPath($doc);
	verify($path->evaluate("count(/freesense/restapi/apitoken[session][username='admin'])") === 0.0
		&& ApiIdentity::authenticate($doc, 'Bearer ' . $token, NOW) === null, "The session survived: $label.");
	verify($path->evaluate("count(/freesense/restapi/apitoken[session][username='ops'])") === 1.0
		&& ApiIdentity::authenticate($doc, 'Bearer ' . $other, NOW) !== null, "Another user's session was removed: $label.");
	if ($label !== 'delete') verify($path->evaluate("count(/freesense/restapi/apitoken[id='abcdef012345'])") === 1.0, "The user's API key was removed: $label.");
}
$env = environment();
$env['store']->editDocument(function (DOMDocument $doc): void {
	(new AccountDocument($doc))->saveUser('admin', ['name' => 'admin', 'descr' => 'Changed description', 'expires' => '', 'disabled' => false, 'keys' => '', 'hash' => null]);
});
$token = $env['service']->login('admin', 'fixture-admin-pass', '192.0.2.84', NOW)['token'];
$env['store']->editDocument(function (DOMDocument $doc): void {
	(new AccountDocument($doc))->saveUser('admin', ['name' => 'admin', 'descr' => 'Edited again', 'expires' => '', 'disabled' => false, 'keys' => '', 'hash' => null]);
});
verify(ApiIdentity::authenticate($env['store']->document(), 'Bearer ' . $token, NOW) !== null, 'An unrelated edit ended the session.');
// A restored or disabled-then-enabled configuration does not revive anything: sessions are gone on disable.

// ---- Byte-for-byte preservation, no password anywhere ------------------------------------------------------------------
$env = environment();
$passwords = ['fixture-admin-pass', 'a wrong guess 1', "b'ad;pass<script>"];
$answers = '';
foreach ([['admin', $passwords[1]], ['admin', $passwords[2]], ['nobody', $passwords[1]]] as [$u, $p]) $answers .= json_encode(
	refusal(fn() => $env['service']->login($u, $p, '192.0.2.90', NOW)));
$session = $env['service']->login('admin', $passwords[0], '192.0.2.90', NOW);
$answers .= json_encode($session);
$env['service']->logout('Bearer ' . $session['token']);
verify(canonical(config($env)) === canonical($env['xml']), 'Login and logout did not restore the configuration byte for byte.');
verify(count(glob($env['dir'] . '/.config-*')) === 0, 'A staging file was left.');
$everything = $answers . implode("\n", $env['log']);
foreach (glob($env['dir'] . '/{,.}*', GLOB_BRACE) as $file) if (is_file($file) && basename($file) !== 'config.xml') $everything .= file_get_contents($file);
foreach (array_slice($passwords, 1) as $secret) verify(!str_contains($everything, $secret), 'A password guess appears in a reply, log or private file.');
verify(!str_contains(config($env), 'fixture-admin-pass') && !str_contains($answers . implode("\n", $env['log']), 'fixture-admin-pass'),
	'The correct password was stored, logged or returned.');
verify(count($env['log']) === 3 && !str_contains(implode("\n", $env['log']), 'admin') && !str_contains(implode("\n", $env['log']), 'nobody'),
	'Log lines must exist for failures only and never name a user.');
verify(array_unique($env['log']) === ["/index.php: webConfigurator authentication error for user 'unknown' from: 192.0.2.90"],
	'A failed sign-in is not logged in the wording sshguard blocks on.');
foreach (glob($env['dir'] . '/*.json') as $file) verify((fileperms($file) & 0777) === 0600, 'A state file is not private.');

// ---- Routes: origin, command header, JSON only, request limit, authentication -----------------------------------------------
$env = environment();
$prefix = dirname(__DIR__) . '/src/usr/local';
$router = new ManagementRouter($prefix, $env['dir'], '', '', 0);
$call = static function (string $method, string $uri, array $body = [], array $extra = []) use (&$router): array {
	BodyWrapper::$body = $body === [] ? '{}' : json_encode($body);
	$server = array_merge(['HTTP_HOST' => '127.0.0.1:8080', 'SERVER_PORT' => 8080, 'REMOTE_ADDR' => '127.0.0.1', 'REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri,
		'HTTP_ORIGIN' => 'http://127.0.0.1:8080', 'CONTENT_TYPE' => 'application/json', 'CONTENT_LENGTH' => (string)strlen(BodyWrapper::$body)], $extra);
	try {
		return $router->dispatch($server)->packet();
	} catch (FormError $error) {
		return $error->response()->packet();
	}
};
$login = ['username' => 'admin', 'password' => 'fixture-admin-pass'];
$command = static fn(string $name): array => ['HTTP_X_FREESENSE_COMMAND' => $name];
verify($call('POST', '/api/v1/auth/login', $login)['body']['error']['code'] === 'command_required', 'Login needs the registered command header.');
verify($call('POST', '/api/v1/auth/login', $login, $command('logout'))['status'] === 400, 'Login accepted another command.');
verify($call('POST', '/api/v1/auth/login', $login, $command('login')
	+ ['HTTP_ORIGIN' => 'http://evil.example'])['body']['error']['code'] === 'origin_required', 'Login accepted a foreign origin.');
verify($call('POST', '/api/v1/auth/login', $login, $command('login') + ['HTTP_ORIGIN' => ''])['status'] === 403, 'Login accepted a missing origin.');
verify($call('POST', '/api/v1/auth/login', $login, $command('login') + ['CONTENT_TYPE' => 'application/x-www-form-urlencoded'])['status'] === 415,
	'Login accepted a form encoding.');
verify($call('POST', '/api/v1/auth/login', $login, $command('login') + ['CONTENT_TYPE' => 'multipart/form-data'])['status'] === 415, 'Login accepted multipart.');
$limit = $call('POST', '/api/v1/auth/login', $login, $command('login') + ['CONTENT_LENGTH' => '20000']);
verify($limit['status'] === 413, 'Login has no small request limit.');
verify($call('POST', '/api/v1/auth/login', $login + ['extra' => 'x'], $command('login'))['status'] === 422, 'Login accepted an unexpected field.');
verify($call('POST', '/api/v1/auth/login', ['username' => 'admin'], $command('login'))['status'] === 422, 'Login accepted a missing password.');
verify($call('GET', '/api/v1/auth/login')['status'] === 405 && $call('PUT', '/api/v1/auth/login', $login, $command('login'))['status'] === 405, 'Login must be POST only.');
verify($call('POST', '/api/v1/auth/login?x=1', $login, $command('login'))['status'] === 400, 'Login accepted a query string.');
verify($call('POST', '/api/v1/auth/login', [1, 2], $command('login'))['status'] === 400, 'Login accepted a JSON array.');
$wrong = $call('POST', '/api/v1/auth/login', ['username' => 'admin', 'password' => 'nope'], $command('login'));
$unknown = $call('POST', '/api/v1/auth/login', ['username' => 'nobody', 'password' => 'nope'], $command('login'));
verify($wrong['status'] === 401 && $wrong === $unknown && !str_contains(json_encode($wrong), 'nope'), 'Route failures are not uniform.');
$ok = $call('POST', '/api/v1/auth/login', $login, $command('login'));
verify($ok['status'] === 200 && isset($ok['body']['data']['token']) && !str_contains(json_encode($ok), 'fixture-admin-pass') && $ok['headers'] === [], 'Route login failed.');
$bearer = ['HTTP_AUTHORIZATION' => 'Bearer ' . $ok['body']['data']['token']];
$read = $call('GET', '/api/v1/session', [], $bearer);
verify($read['status'] === 200 && $read['body']['data']['authenticated'] === true, 'The session key does not open the session read: ' . json_encode($read));
verify($call('GET', '/api/v1/auth/logout', [], $bearer)['status'] === 405, 'Logout must be POST.');
verify($call('POST', '/api/v1/auth/logout', [], ['HTTP_X_FREESENSE_COMMAND' => 'logout'])['status'] === 401, 'Unauthenticated logout answered.');
verify($call('POST', '/api/v1/auth/logout', [], $bearer)['status'] === 400, 'Logout needs the command header.');
verify($call('POST', '/api/v1/auth/logout', [], $bearer + $command('login'))['status'] === 400, 'Logout accepted the login command.');
verify($call('POST', '/api/v1/auth/logout', [], $bearer + $command('logout') + ['HTTP_ORIGIN' => 'http://evil.example'])['status'] === 403, 'Logout accepted a foreign origin.');
verify($call('GET', '/api/v1/session', [], $bearer)['status'] === 200, 'A refused logout ended the session.');
$out = $call('POST', '/api/v1/auth/logout', [], $bearer + $command('logout'));
verify($out['status'] === 200 && $out['body']['data'] === ['revoked' => true], 'Logout failed: ' . json_encode($out));
verify($call('GET', '/api/v1/session', [], $bearer)['status'] === 401, 'The key still works after logout.');
// The idle timeout answers 401 with its own code.
$ok = $call('POST', '/api/v1/auth/login', $login, $command('login'));
$bearer = ['HTTP_AUTHORIZATION' => 'Bearer ' . $ok['body']['data']['token']];
file_put_contents($env['dir'] . '/session-activity.json', json_encode([substr($ok['body']['data']['token'], 4, 12) => time() - SessionKeys::IDLE - 5]));
chmod($env['dir'] . '/session-activity.json', 0600);
$idle = $call('GET', '/api/v1/session', [], $bearer);
verify($idle['status'] === 401 && $idle['body']['error']['code'] === 'session_expired' && $idle['headers'] === ['WWW-Authenticate' => 'Bearer'],
	'An idle session was not refused.');
// A key ID of digits only is an integer array key in PHP; its recorded activity counts all the same.
$digits = new DOMDocument();
$digits->loadXML('<freesense><restapi><apitoken><id>123456789012</id><created>1</created><session/></apitoken></restapi></freesense>');
$header = 'Bearer fsk_123456789012_' . str_repeat('a', 43);
file_put_contents($env['dir'] . '/session-activity.json', json_encode(['123456789012' => time() - 5]));
verify((new SessionKeys($env['dir']))->active($digits, $header, time()), 'The activity of a numeric key ID was not read.');
file_put_contents($env['dir'] . '/session-activity.json', json_encode(['123456789012' => time() - SessionKeys::IDLE - 5]));
verify(!(new SessionKeys($env['dir']))->active($digits, $header, time()), 'An idle numeric key ID was not refused.');
// Throttling through the route: the default threshold blocks the thirty-first attempt.
$env2 = environment();
$router = new ManagementRouter($prefix, $env2['dir'], '', '', 0);
settings($env2['dir'], ['threshold' => 4, 'block' => 120, 'window' => 600, 'pass' => []]);
for ($i = 0; $i < 4; $i++) verify($call('POST', '/api/v1/auth/login', ['username' => 'admin', 'password' => "bad$i"],
	$command('login'))['status'] === 401, 'A failure answered unexpectedly.');
$blocked = $call('POST', '/api/v1/auth/login', $login, $command('login'));
verify($blocked['status'] === 403 && $blocked['body']['error']['code'] === 'login_blocked', 'The route did not block after the threshold.');
// REST API off: the WebUI still signs in and works; external API keys and clients are refused (the pinned session bridge).
$secret = str_repeat('K', 43);
$externalKey = '<apitoken><id>aaaaaaaaaaaa</id><username>admin</username><hash>' . hash('sha256', $secret) . '</hash></apitoken>';
$external = ['HTTP_AUTHORIZATION' => "Bearer fsk_aaaaaaaaaaaa_$secret"];
$env3 = environment();
$withKey = str_replace('<restapi>', '<restapi>' . $externalKey, config($env3));
verify(str_contains($withKey, $externalKey), 'The fixture holds no REST API section to extend.');
$restOff = str_replace('<enable></enable>', '', $withKey);
// Allowed networks that exclude the browser and the key: they limit external access only.
$narrow = static fn(string $xml): string => str_replace('<restapi>', '<restapi><allowednetworks>198.51.100.0/24</allowednetworks>', $xml);
$peer = ['HTTP_X_FREESENSE_PEER' => '192.0.2.44'];
foreach (['REST off' => $restOff, 'REST off, narrow list' => $narrow($restOff), 'REST on, narrow list' => $narrow($withKey),
	'no REST section' => preg_replace('~<restapi>.*?</restapi>~s', '', config($env3))] as $case => $xml) {
	$env3 = environment();
	file_put_contents($env3['dir'] . '/config.xml', $xml);
	$router = new ManagementRouter($prefix, $env3['dir'], '', '', 0);
	$ok = $call('POST', '/api/v1/auth/login', $login, $command('login') + $peer);
	verify($ok['status'] === 200, "$case: the WebUI cannot sign in: " . json_encode($ok));
	$bearer = ['HTTP_AUTHORIZATION' => 'Bearer ' . $ok['body']['data']['token']] + $peer;
	verify($call('GET', '/api/v1/session', [], $bearer)['status'] === 200, "$case: the session cannot read.");
	verify($call('GET', '/api/v1/forms', [], $bearer)['status'] === 200, "$case: the session cannot load its forms.");
	// A write passes the second authorization under the configuration lock (only the revision is stale here).
	$write = $call('PUT', '/api/v1/system/rest-api/settings', ['revision' => str_repeat('0', 64), 'allowednetworks' => '', 'log_level' => 'off',
		'log_days' => 1, 'log_mb' => 1], $bearer + $command('saveRestApiSettings'));
	verify($write['status'] !== 403 && $write['status'] !== 404, "$case: the session cannot write: " . json_encode($write));
	verify(str_contains($case, 'REST on') || !preg_match('~<restapi>(?:(?!</restapi>).)*<enable[ />]~s', config($env3)), "$case: signing in switched the REST API on.");
	verify($call('GET', '/api/v1/session', [], $peer)['status'] === ($case === 'REST on, narrow list' ? 403 : 401), "$case: no credential was answered.");
	// An ended session is told to sign in again, whatever the API settings say.
	verify($call('GET', '/api/v1/session', [], ['HTTP_AUTHORIZATION' => 'Bearer fsk_cccccccccccc_' . str_repeat('c', 43)] + $peer)['status'] === 401, "$case: an ended session is not answered with 401.");
	verify($call('GET', '/api/v1/session', [], ['HTTP_AUTHORIZATION' => 'Bearer fsk_bbbbbbbbbbbb_' . $secret] + $peer)['status'] !== 200,
		"$case: an unknown key was answered.");
	if ($case !== 'no REST section') {
		$refused = $call('GET', '/api/v1/session', [], $external + $peer);
		verify($case === 'REST on, narrow list' ? $refused['status'] === 403 && $refused['body']['error']['code'] === 'network_not_allowed'
			: $refused['status'] === 404 && $refused['body']['error']['code'] === 'not_enabled', "$case: the API key was not refused: " . json_encode($refused));
		$write = $call('PUT', '/api/v1/system/rest-api/settings', ['revision' => str_repeat('0', 64), 'allowednetworks' => '', 'log_level' => 'off',
			'log_days' => 1, 'log_mb' => 1], $external + $peer + $command('saveRestApiSettings'));
		verify(in_array($write['status'], [403, 404], true), "$case: the API key could write.");
	}
	verify($call('POST', '/api/v1/auth/logout', [], $bearer + $command('logout'))['status'] === 200, "$case: the session cannot sign out.");
}
// With REST on and no list, the same key is served: the refusals above come from the settings.
$env3 = environment();
file_put_contents($env3['dir'] . '/config.xml', $withKey);
$router = new ManagementRouter($prefix, $env3['dir'], '', '', 0);
verify($call('GET', '/api/v1/session', [], $external + $peer)['status'] !== 404 && $call('GET', '/api/v1/session', [], $external + $peer)['status'] !== 401,
	'The external key is unknown to the fixture.');
// A pasted API key is external access: the sign-in page offers it only while the REST API is on.
$keySignIn = static fn(string $enable): bool => \FreeSense\Web\AdminAccessSettings::keySignInEnabled(static fn() => \FreeSense\Config\ConfigurationDocument::parse(
	'<freesense format="2.0"><system><webgui><apikeysignin/></webgui></system><restapi>' . $enable . '</restapi></freesense>'));
verify($keySignIn('<enable/>') && !$keySignIn(''), 'API key sign-in is offered while the REST API is off.');
// The client descriptors and the page script carry the same limits.
$script = file_get_contents($prefix . '/www/assets/shell/sign-in.js');
foreach (\FreeSense\Http\SignInRoutes::descriptors()['login']['fields'] as $name => $field) {
	verify(
		str_contains(
		$script, "$name: {type: 'string', required: " . ($field['required'] ? 'true' : 'false') . ", label: '{$field['label']}', "
		. (isset($field['minBytes']) ? "minBytes: {$field['minBytes']}, " : '') . "maxBytes: {$field['maxBytes']}"), "The page descriptor for $name differs.");
}

echo "PasswordSignInTest: $checks checks passed\n";
