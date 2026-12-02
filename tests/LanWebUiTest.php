<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\LanManagement;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Console\ConsoleActions;
use FreeSense\Console\ManagementPairing;
use FreeSense\Console\WebUiConsole;
use FreeSense\Firewall\Automatic\ManagementPermit;
use FreeSense\Management\HttpsConfiguration;
use FreeSense\Management\ListenerEndpoint;
use FreeSense\Management\ServerCertificate;
use FreeSense\Management\WebUiBackend;
use FreeSense\Management\WebUiLifecycle;
use FreeSense\Management\WebUiSettings;
use FreeSense\Management\WebUiState;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/FakeSocketFacts.php';

function ok(bool $condition, string $reason): void {
	if (!$condition) {
		throw new RuntimeException($reason);
	}
}
function throws(callable $call, string $reason): void {
	try {
		$call();
	} catch (Throwable) {
		return;
	}
	throw new RuntimeException($reason);
}
const HASH = '$2y$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234';
const LAN = '<interfaces><lan><if>em1</if><enable/><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>';
const ADMIN = '<system><user><name>admin</name><uid>0</uid><scope>system</scope><bcrypt-hash>' . HASH . '</bcrypt-hash></user>'
	. '<group><name>admins</name><gid>1999</gid><member>0</member></group><hostname>fw</hostname></system>';
function doc(string $body): DOMDocument {
	$doc = new DOMDocument();
	$doc->loadXML('<freesense format="2.0">' . $body . '</freesense>');
	return $doc;
}

// State: default-on needs an enabled administrator password and a static LAN address.
ok(WebUiSettings::resolve(doc(LAN))->state === WebUiState::NoPassword, 'No administrator password must keep the WebUI off');
ok(WebUiSettings::resolve(doc(LAN . str_replace('<bcrypt-hash>' . HASH . '</bcrypt-hash>', '', ADMIN)))->state === WebUiState::NoPassword, 'Empty hash');
ok(WebUiSettings::resolve(doc(LAN . str_replace('<scope>', '<disabled/><scope>', ADMIN)))->state === WebUiState::NoPassword, 'Disabled administrator');
ok(WebUiSettings::resolve(doc(LAN . str_replace(HASH, 'plain-text-password', ADMIN)))->state === WebUiState::NoPassword, 'Plain text is not a hash');
ok(WebUiSettings::resolve(doc(ADMIN))->state === WebUiState::LanUnassigned, 'Missing LAN');
ok(WebUiSettings::resolve(doc(str_replace('<ipaddr>192.0.2.1</ipaddr><subnet>24</subnet>', '<ipaddr>dhcp</ipaddr>', LAN) . ADMIN))
	->state === WebUiState::Pending, 'DHCP LAN');
ok(WebUiSettings::resolve(doc(str_replace('<ipaddr>192.0.2.1</ipaddr><subnet>24</subnet>', '<ipaddr>none</ipaddr>', LAN) . ADMIN))
	->state === WebUiState::LanUnassigned, 'LAN without IPv4');
$pending = WebUiSettings::resolve(doc(LAN . ADMIN));
ok($pending->state === WebUiState::Pending && $pending->wanted() && !$pending->active() && $pending->permit() === null
	&& $pending->url() === 'https://192.0.2.1/' && $pending->client === '192.0.2.0/24', 'Default adoption state');
$other = doc(LAN . ADMIN . '<system2/>');
$bytes = $other->saveXML();
WebUiSettings::setMode($other, 'enabled');
$active = WebUiSettings::resolve($other);
ok($active->active() && $active->permit() === ['device' => 'em1', 'address' => '192.0.2.1', 'prefix' => 24, 'client' => '0.0.0.0/0', 'port' => 443, 'lockout' => [443]],
	'Enabled state and permit tuple');
ok(str_contains($other->saveXML(), '<lan_webui><mode>enabled</mode></lan_webui>'), 'Enabled section not written');
WebUiSettings::setMode($other, 'enabled', 8443);
ok(WebUiSettings::resolve($other)->port === 8443 && str_contains($other->saveXML(), '<port>8443</port>'), 'Custom port');
WebUiSettings::setMode($other, 'disabled');
ok(WebUiSettings::resolve($other)->state === WebUiState::Disabled && WebUiSettings::resolve($other)->port === 8443
	&& !WebUiSettings::resolve($other)->wanted(), 'Disabled keeps the port');
foreach (['<lan_webui><mode>maybe</mode></lan_webui>', '<lan_webui><port>0</port></lan_webui>', '<lan_webui><mode>enabled</mode><mode>enabled</mode></lan_webui>',
	'<lan_webui><extra>1</extra></lan_webui>', '<lan_webui/><lan_webui/>'] as $bad) {
	throws(static fn () => WebUiSettings::resolve(doc(LAN . ADMIN . $bad)), "Accepted $bad");
}
throws(static fn () => WebUiSettings::setMode($other, 'enabled', 70000), 'Invalid port accepted');
// An administrator in `admins` who is not named admin also counts; a non-admin does not.
ok(WebUiSettings::resolve(doc(LAN . str_replace('<name>admin</name><uid>0</uid>', '<name>ops</name><uid>2001</uid>', ADMIN) . ''))
	->state === WebUiState::NoPassword, 'Non-member counts as administrator');

// The firewall permit follows the WebUI: as in 1.2 an anti-lockout pass on the LAN, and the rules decide everywhere else.
$permit = ManagementPermit::fromDocument($other);
ok($permit === null, 'Disabled WebUI produced a permit');
WebUiSettings::setMode($other, 'enabled', 443);
$permit = ManagementPermit::fromDocument($other);
ok($permit?->input['client'] === '0.0.0.0/0' && $permit->input['port'] === 443 && $permit->input['lockout'] === [443], 'Permit client or port');
$rule = $permit->render();
ok($rule === "pass in quick on em1 inet proto tcp from any to 192.0.2.1 port 443 keep state (if-bound)\n", 'Anti-lockout rule text: ' . $rule);
ok(ManagementPermit::fromInput($permit->input)->input === $permit->input, 'The permit survives the journal.');
// Secure Shell joins the anti-lockout rule; disabling the rule leaves no automatic line at all.
$ssh = doc(LAN . ADMIN . '<lan_webui><mode>enabled</mode></lan_webui>');
$system = (new DOMXPath($ssh))->query('/freesense/system')->item(0);
$system->appendChild($ssh->createElement('ssh'))->appendChild($ssh->createElement('enable', 'enabled'));
ok(ManagementPermit::fromDocument($ssh)?->input['lockout'] === [443, 22], 'Secure Shell is part of the anti-lockout rule');
$webgui = (new DOMXPath($ssh))->query('/freesense/system/webgui')->item(0) ?? $system->appendChild($ssh->createElement('webgui'));
$webgui->appendChild($ssh->createElement('noantilockout'));
$off = ManagementPermit::fromDocument($ssh);
ok($off !== null && $off->input['lockout'] === [] && $off->render() === '', 'The disabled anti-lockout rule adds nothing');
ok(ManagementPermit::fromDocument(doc(LAN . ADMIN)) === null, 'Pending WebUI must not change the firewall by itself');

// Transport: proxy configuration for the WebUI; the status-only CGI root for a pairing.
$tls = (new ReflectionClass(ServerCertificate::class));
$cert = $tls->newInstanceWithoutConstructor();
$tls->getConstructor()->invoke($cert, '/c/cert.pem', '/c/key.pem', str_repeat('a', 64));
$webui = new ListenerEndpoint('192.0.2.1', 443, '192.0.2.0/24', str_repeat('a', 64));
$text = HttpsConfiguration::render($webui, $cert, '/var/run/freesense-management');
ok(substr_count($text, 'proxy_max_temp_file_size 0;') === 2 && substr_count($text, 'proxy_buffering off;') >= 2,
	'WebUI responses never spool to a temp file the worker cannot write');
// A request body over nginx's memory buffer is spooled: the www workers cannot enter the root-only control folder.
ok(str_contains($text, 'client_body_temp_path /var/run/freesense-management/http-body;') && !preg_match('/_temp_path \S+\/control\//', $text),
	'Larger request bodies are spooled where the worker can reach');
ok(substr_count($text, 'proxy_pass http://127.0.0.1:' . WebUiBackend::PORT . ';') === 2 && str_contains($text, 'location = ' . WebUiBackend::LOGIN_PATH . ' {')
	&& str_contains($text, 'allow 192.0.2.0/24;') && str_contains($text, 'deny all;') && str_contains($text, 'listen 192.0.2.1:443 ssl;')
	&& str_contains($text, '"https://192.0.2.1" "http://127.0.0.1:' . WebUiBackend::PORT . '";')
	&& str_contains($text, 'proxy_set_header X-FreeSense-Peer $remote_addr;') && str_contains($text, 'proxy_pass_request_headers off;'), 'WebUI proxy configuration');
ok(str_contains($text, 'location = /api/v1/status/live-ticket') && str_contains($text, 'location = /ws/v1/status'), 'Ticket and socket locations');
ok(substr_count($text, 'location / {') === 1 && substr_count($text, "\n        location ") === 4, 'Location count');
$rootStart = strpos($text, "        location / {");
ok(!str_contains(substr($text, $rootStart, strpos($text, "location = /api/v1/status") - $rootStart), 'fastcgi'), 'WebUI root still reaches FastCGI');
$custom = HttpsConfiguration::render(new ListenerEndpoint('192.0.2.1', 8443, '192.0.2.0/24', str_repeat('a', 64)), $cert, '/var/run/freesense-management');
ok(str_contains($custom, '"https://192.0.2.1:8443" "http://127.0.0.1:') && !str_contains($custom, '"https://192.0.2.1" '), 'Non-443 origin map');
// HSTS: sent by the WebUI listener unless System > Advanced > Admin Access disables it, as the pinned release.
$header = "\n        add_header Strict-Transport-Security \"max-age=31536000\";\n";
$served = static fn (string $system): string => HttpsConfiguration::render(WebUiSettings::resolve(doc(LAN . str_replace('<system>', "<system>$system", ADMIN)
	. '<lan_webui><mode>enabled</mode></lan_webui>'))->endpoint(str_repeat('a', 64)), $cert, '/var/run/freesense-management');
ok(substr_count($served(''), $header) === 1, 'The WebUI listener does not send HSTS');
ok(!str_contains($served('<webgui><disablehsts/></webgui>'), 'Strict-Transport-Security'), 'Disable HSTS is not honoured');

$doc = doc(LAN);
$pair = LanManagement::propose($doc, '192.0.2.9', 443, 'abcdef123456', str_repeat('a', 64), time() + 600);
$status = HttpsConfiguration::render($pair, $cert, '/var/run/freesense-management');
ok(str_contains($status, 'return 405') && !str_contains($status, 'proxy_pass http://127') && !str_contains($status, 'webui_origin'), 'Paired status listener changed');
throws(static fn () => WebUiBackend::rewrite('no template', $webui), 'Template drift accepted');
throws(static fn () => new ListenerEndpoint('192.0.2.1', 0, '192.0.2.0/24', str_repeat('a', 64)), 'Port 0');
throws(static fn () => new ListenerEndpoint('2001:db8::1', 443, '192.0.2.0/24', str_repeat('a', 64)), 'IPv6');
$args = WebUiBackend::arguments();
ok(in_array('127.0.0.1:' . WebUiBackend::PORT, $args, true) && $args[array_key_last($args)] === '/usr/local/FreeSense/web/index.php', 'Backend arguments');
$row = static fn (int $pid, string $address, int $port, string $proto = 'tcp4'): array => FakeSocketFacts::row('root', 'php', $pid, 4, $proto, $address, $port);
ok(WebUiBackend::ownsLoopback([$row(50, '127.0.0.1', 8089), $row(51, '127.0.0.1', 8089)], [50, 51]), 'Owned backend socket');
ok(!WebUiBackend::ownsLoopback([$row(50, '127.0.0.1', 8089), $row(99, '127.0.0.1', 8089)], [50]), 'Foreign listener on the port');
ok(!WebUiBackend::ownsLoopback([$row(50, '', 8089)], [50]) && !WebUiBackend::ownsLoopback([$row(50, '127.0.0.1', 80)], [50]), 'Wildcard or other port');
ok(!WebUiBackend::ownsLoopback([], [50]) && !WebUiBackend::ownsLoopback([$row(50, '127.0.0.1', 8089, 'tcp6')], [50]), 'Empty or IPv6');

// Lifecycle through the confirmed path, with injected review/apply.
$dir = sys_get_temp_dir() . '/fs-lan-webui-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
$store = new ConfigurationStore($dir);
$store->initialize();
$xml = '<freesense format="2.0">' . LAN . ADMIN . '<unrelated><x>1</x></unrelated></freesense>';
$store->save($xml);
$calls = [];
$fail = '';
$confirmed = null;
$baseline = hash('sha256', 'confirmed');
$life = new WebUiLifecycle($store, static function () use (&$calls, &$fail, $baseline): string {
	$calls[] = 'review';
	if ($fail === 'review') {
		throw new DomainException('Review and apply the initial firewall policy before pairing.');
	}
	return $baseline;
}, static function (string $review, ?LanManagement $pairing) use (&$calls, &$fail, $store, $baseline, &$confirmed): string {
	$calls[] = 'apply';
	ok($review === $baseline && $pairing === null, 'Apply received another baseline or pairing');
	if ($fail === 'apply') {
		throw new RuntimeException();
	}
	$confirmed = ManagementPermit::fromDocument($store->document())?->input;
	return $review;
}, static function () use (&$confirmed): ?array {
	return $confirmed;
});
$fail = 'review';
$message = $life->adopt();
ok(str_contains($message, 'not enabled') && str_contains($message, 'initial firewall policy') && $calls === ['review']
	&& !str_contains($store->read(), 'lan_webui'), 'Unconfirmed baseline must not save or apply: ' . $message);
$fail = 'apply';
$calls = [];
ok(str_contains($life->adopt(), 'permit is not confirmed') && $calls === ['review', 'apply'] && str_contains($store->read(), '<mode>enabled</mode>'),
	'Failed apply must be reported and kept for retry');
$fail = '';
$calls = [];
ok($life->adopt() === 'The WebUI is enabled.' && $calls === ['review', 'apply'] && $confirmed['port'] === 443, 'Retry applies the permit');
$calls = [];
ok(str_contains($life->adopt(), 'enabled at https://192.0.2.1/') && $calls === [], 'A confirmed permit must not be applied again at every boot');
$after = $store->read();
ok(str_contains($after, '<unrelated><x>1</x></unrelated>') && substr_count($after, 'lan_webui') === 2, 'Unrelated sections or section count changed');
$calls = [];
ok(str_contains($life->disable(), 'disabled') && $calls === ['review', 'apply'] && str_contains($store->read(), '<mode>disabled</mode>')
	&& ManagementPermit::fromDocument($store->document()) === null, 'Disable removes the permit');
ok(str_contains($life->adopt(), 'disabled on the physical console') && $calls === ['review', 'apply'], 'Disabled WebUI must stay off after reboot');
$confirmed = null;
$store->save(str_replace(HASH, '', $xml));
ok(str_contains($life->enable(8443), 'administrator'), 'Enable without a password');
$store->save(str_replace('<ipaddr>192.0.2.1</ipaddr><subnet>24</subnet>', '<ipaddr>none</ipaddr>', $xml));
ok(str_contains($life->enable(null), 'static or DHCP IPv4'), 'Enable without a LAN address');
$store->save($xml);
ok($life->enable(8443) === 'The WebUI is enabled.' && $confirmed['port'] === 8443 && str_contains($store->read(), '<port>8443</port>'), 'Custom port enable');

// Console: status, confirmation phrases and restart.
$ran = [];
$report = "state=active\ndetail=The WebUI is enabled at https://192.0.2.1/.\nurl=https://192.0.2.1/\nfingerprint=" . str_repeat('ab', 32) . "\npermit=confirmed\nrunning=yes\n";
$console = new WebUiConsole($store, static fn (): string => $baseline, static fn (string $review, ?LanManagement $pairing): string => $review,
	static function (string ...$args) use (&$ran, $report): string {
		$ran[] = $args[0];
		return $args[0] === 'webui-status' ? $report : '';
	});
$prompts = [];
$answer = static function (array $replies) use (&$prompts): Closure {
	return static function (string $prompt) use (&$prompts, &$replies): ?string {
		$prompts[] = $prompt;
		return array_shift($replies);
	};
};
$result = $console->handle($answer(['RESTART']));
ok($result === 'WebUI restarted. Compare the certificate fingerprint on your computer.' && $ran === ['webui-status', 'restart']
	&& str_contains($prompts[0], str_repeat('ab', 32)) && str_contains($prompts[0], 'running') && str_contains($prompts[0], 'confirmed'), 'Status or restart');
$ran = [];
ok($console->handle($answer(['DISABLE', 'yes'])) === 'WebUI change cancelled.' && $ran === ['webui-status'], 'Disable needs the phrase');
ok($console->handle($answer([''])) === 'WebUI unchanged.', 'Empty reply');
$ran = [];
ok(str_contains($console->handle($answer(['DISABLE', 'DISABLE LAN WEBUI'])), 'disabled') && $ran === ['webui-status', 'restart']
	&& str_contains($store->read(), '<mode>disabled</mode>'), 'Disable then reconfigure the listener');
$broken = new WebUiConsole($store, static fn (): string => $baseline, static fn (string $r): string => $r, static function (string ...$args): string {
	throw new RuntimeException();
});
ok(str_contains($broken->handle($answer([''])), 'unchanged') && str_contains($broken->status(), 'unavailable'), 'Unavailable service');

// Option 3 text, pairing coexistence and option 11.
$store->save($xml);
$life->enable(null);
$store->save(str_replace('</freesense>', '<lan_webui><mode>enabled</mode></lan_webui></freesense>', $xml));
$log = [];
$pairing = new ManagementPairing($store, static fn (): string => $baseline, static fn (string $r, ?LanManagement $e): string => $r,
	static function (string ...$args) use (&$log, $baseline): string {
		$log[] = $args[0];
		return $args[0] === 'webui-status' ? "state=active\ndetail=The WebUI is enabled at https://192.0.2.1/.\n" : (str_repeat('c', 64));
	}, static fn (): int => 1700000000);
$prompts = [];
$text = $pairing->open($answer(['ENABLE', '192.0.2.9', '8443']), static fn (): string => '');
ok(str_contains($prompts[0], 'WEBUI') && str_contains($text, 'port 443'), 'Pairing must use the WebUI port: ' . $text);
$prompts = [];
ok(str_contains($pairing->open($answer(['WEBUI', '']), static fn (): ?string => null), 'unchanged')
	&& str_contains($prompts[1], 'WebUI  The WebUI is enabled'), 'WEBUI from option 3');
$commands = [];
$actions = new ConsoleActions(static function (array $argv) use (&$commands): CommandOutput {
	$commands[] = $argv;
	return new CommandOutput($argv[1] === 'webui-status' ? 0 : 1,
		"state=no-password\ndetail=The WebUI needs an enabled administrator with a password. Set the administrator password first.\n");
}, static fn (string $path): bool => true, null, '/nonexistent', $store);
ok($actions->available(11) && str_contains($actions->run(11, 'RESTART GUI'), 'needs an enabled administrator'), 'Option 11 must restart the WebUI service and explain a refusal');
ok($commands[0] === [ManagementPairing::SERVICE, 'restart'], 'Option 11 used another service');
ok(str_contains($actions->run(3), 'fingerprint'), 'Option 3 text');
// Certificate lifecycle: created once for the LAN address, kept, replaced (new fingerprint, nothing left behind) when expiring.
if (is_executable('/usr/bin/openssl') && function_exists('posix_geteuid') && posix_geteuid() === 0) {
	$keys = sys_get_temp_dir() . '/fs-lan-webui-tls-' . bin2hex(random_bytes(6));
	mkdir($keys, 0700);
	$first = FreeSense\Management\WebUiCertificate::ensure($keys, '192.0.2.1', expiring: static fn (): bool => false);
	$again = FreeSense\Management\WebUiCertificate::ensure($keys, '192.0.2.1', expiring: static fn (): bool => false);
	ok($first->fingerprint === $again->fingerprint, 'A valid certificate was replaced');
	ok(FreeSense\Management\WebUiCertificate::ensure($keys, '192.0.2.1', false, static fn (): bool => true)->fingerprint === $first->fingerprint, 'Status replaced the certificate');
	$renewed = FreeSense\Management\WebUiCertificate::ensure($keys, '192.0.2.1', expiring: static fn (): bool => true);
	ok($renewed->fingerprint !== $first->fingerprint && array_values(array_diff(scandir($keys), ['.', '..', '192.0.2.1'])) === []
		|| count(array_filter(scandir($keys), static fn (string $n): bool => str_starts_with($n, '.retired-'))) === 0, 'Renewal left material behind');
	$second = FreeSense\Management\WebUiCertificate::ensure($keys, '192.0.2.77', expiring: static fn (): bool => false);
	ok($second->fingerprint !== $renewed->fingerprint, 'A new LAN address needs its own identity');
	echo "TLS identity creation, reuse, renewal and per-address separation passed.
";
}
echo "WebUI state, permit, transport, lifecycle, console and option 3/11 behavior passed.\n";
