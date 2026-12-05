<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Auth\Accounts\{AccountOs, AccountService, AdministratorAccount, BcryptHasher};
use FreeSense\Config\{ConfigurationDocument, ConfigurationStore};
use FreeSense\Console\{AdministratorPasswordScreen, ConsoleActions, ConsoleDashboard, ConsoleOverview};
use FreeSense\Network\Diagnostics\SnapshotCollector;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
require __DIR__.'/FakeNetworkFacts.php';
require_once __DIR__ . '/FakeSystemFacts.php';
require __DIR__ . '/AccountFakeSystem.php';

$checks = 0;
function screen(bool $result, string $message): void {
	global $checks;
	$checks++;
	if (!$result) {
		throw new RuntimeException($message);
	}
}

const SECRET = 'correct horse battery';

function screenEnv(?string $xml = null): array {
	$root = sys_get_temp_dir() . '/console-admin-' . bin2hex(random_bytes(4));
	mkdir($root . '/cfg', 0700, true);
	if ($xml !== null) {
		file_put_contents($root . '/cfg/config.xml', $xml);
	}
	$system = new AccountFakeSystem($root . '/os');
	$system->users['root'] = ['name' => 'root', 'hash' => '*', 'uid' => '0', 'gid' => '0', 'comment' => 'Charlie &', 'home' => '/root', 'shell' => '/bin/sh'];
	$store = new ConfigurationStore($root . '/cfg');
	$store->initialize();
	$service = new AccountService($store, new AccountOs($system->run(), $root . '/os'), new BcryptHasher(4));
	return ['store' => $store, 'system' => $system, 'screen' => new AdministratorPasswordScreen($store, $service), 'root' => $root,
		'config' => static fn(): string => file_get_contents($root . '/cfg/config.xml')];
}

/** A scripted terminal. Hidden prompts and their answers are kept apart so a leak into a prompt is visible. */
final class Seen {
	public array $ask = [];
	public array $hidden = [];
}

function terminal(array $visible, array $hidden): array {
	$seen = new Seen();
	$ask = function (string $prompt) use (&$visible, $seen): ?string {
		$seen->ask[] = $prompt;
		return array_shift($visible);
	};
	$askHidden = function (string $prompt) use (&$hidden, $seen): ?string {
		$seen->hidden[] = $prompt;
		return array_shift($hidden);
	};
	return [$ask, $askHidden, $seen];
}

function leak(Seen $seen, string $output, string $secret): bool {
	return str_contains(json_encode([$seen->ask, $seen->hidden]) . $output, $secret);
}

/* ---- first boot ---- */
$env = screenEnv();
screen($env['screen']->state() === 'locked' && $env['screen']->needsPassword(), 'a fresh appliance needs the password');
[$ask, $hidden, $seen] = terminal([], [SECRET, 'different one!', 'short', 'short', SECRET, SECRET]);
$out = $env['screen']->firstBoot($ask, $hidden);
screen(str_contains($seen->hidden[0], 'Set the administrator password') && str_contains($seen->hidden[0], '"admin"'), 'the screen says what it is for');
screen(str_contains(implode("\n", $seen->hidden), 'passwords do not match') && str_contains(implode("\n", $seen->hidden), 'at least 8 characters')
	&& str_contains(implode("\n", $seen->hidden), 'must be at least 8 characters long'), 'mismatch and policy refusals are shown');
$env2 = screenEnv();
[$ask, $hidden, $seen2] = terminal([], ['admin', 'admin', SECRET, SECRET]);
$env2['screen']->firstBoot($ask, $hidden);
screen(str_contains(implode("\n", $seen2->hidden), 'identical to the username') && $env2['screen']->state() === 'set', 'a password equal to the user name is refused');
screen(str_contains($out, 'is set') && !$env['screen']->needsPassword() && $env['screen']->state() === 'set', 'third attempt sets it');
screen(!leak($seen, $out, SECRET) && !str_contains($env['config']() . json_encode($env['system']->log) . json_encode($env['system']->stdin), SECRET),
	'the password appears in no prompt, message, config or command');
$note = json_decode((string)file_get_contents($env['root'] . '/cfg/config-revision.json'), true);
screen(is_array($note) && preg_match('/\A[A-Za-z0-9._-]+@console\z/', (string)$note['user']) === 1 && $note['description'] === 'Set the administrator password'
	&& FreeSense\Config\ChangeAttribution::current() === null, 'the first password is attributed to the console and the attribution ends');
$hash = (new FreeSense\Auth\Accounts\AccountDocument($env['store']->document()))->user('admin')['hash'];
screen(password_verify(SECRET, $hash) && $env['system']->users['root']['hash'] === $hash, 'hash verifies and the OS agrees');

foreach ([[[''], 'Cancelled'], [[null], 'not accepted'], [['abcdefgh', 'abcdefgi', 'abcdefgh', 'abcdefgi', 'abcdefgh', 'abcdefgi'], 'Too many attempts']] as [$answers, $expect]) {
	$env = screenEnv();
	[$ask, $hidden, $seen] = terminal([], $answers);
	$out = $env['screen']->firstBoot($ask, $hidden);
	screen(str_contains($out, $expect) && $env['screen']->state() === 'locked'
		&& $env['config']() === ConfigurationStore::INITIAL_XML, "first boot: $expect leaves the account locked");
}

/* ---- recovery ---- */
$withKeys = file_get_contents(__DIR__ . '/fixtures/accounts/pinned-config.xml');
$env = screenEnv($withKeys);
foreach (['', 'reset administrator password', ' RESET ADMINISTRATOR PASSWORD', 'RESET ADMINISTRATOR PASSWORD ', 'yes', null] as $wrong) {
	[$ask, $hidden, $seen] = terminal([$wrong], [SECRET, SECRET]);
	$before = $env['config']();
	$out = $env['screen']->recover($ask, $hidden);
	screen(str_contains($out, 'cancelled') && $seen->hidden === [] && $env['config']() === $before, 'recovery needs the exact phrase: ' . var_export($wrong, true));
}
[$ask, $hidden, $seen] = terminal([AdministratorPasswordScreen::RESET], [SECRET, SECRET]);
$out = $env['screen']->recover($ask, $hidden);
screen(str_contains($seen->ask[0], 'session key and API key') && str_contains($seen->ask[0], AdministratorPasswordScreen::RESET), 'the warning names the effect');
$xpath = new DOMXPath($env['store']->document());
screen(str_contains($out, 'is set') && password_verify(SECRET, (new FreeSense\Auth\Accounts\AccountDocument($env['store']->document()))->user('admin')['hash'])
	&& $xpath->evaluate("count(/freesense/restapi/apitoken[username='admin'])") === 0.0
	&& $xpath->evaluate("count(/freesense/restapi/apitoken[username='ops'])") === 1.0, 'recovery sets the password and revokes only the administrator keys');
screen(!leak($seen, $out, SECRET), 'recovery never echoes the password');
// Recovery of a locked account needs no phrase.
$env = screenEnv();
[$ask, $hidden, $seen] = terminal([], [SECRET, SECRET]);
screen(str_contains($env['screen']->recover($ask, $hidden), 'is set') && $seen->ask === [], 'locked account: option 18 is the first-boot step');
// A service failure reports nothing about the password.
$env = screenEnv();
$env['system']->failOn = 'useradd';
[$ask, $hidden, $seen] = terminal([], [SECRET, SECRET]);
$out = $env['screen']->firstBoot($ask, $hidden);
screen(str_contains($out, 'could not be set') && $env['config']() === ConfigurationStore::INITIAL_XML && !leak($seen, $out, SECRET), 'an OS failure leaves the account locked');

// The first password starts the WebUI, which does not listen without one; a later reset does not restart it.
foreach ([true, false] as $works) {
	$env = screenEnv();
	$started = 0;
	$screen = new AdministratorPasswordScreen($env['store'], new AccountService($env['store'], new AccountOs($env['system']->run(), $env['root'] . '/os'),
		new BcryptHasher(4)), firstPassword: static function () use (&$started, $works): bool {
			$started++;
			return $works;
		});
	[$ask, $hidden] = terminal([], ['']);
	$screen->firstBoot($ask, $hidden);
	screen($started === 0, 'a cancelled step starts nothing');
	[$ask, $hidden] = terminal([], [SECRET, SECRET]);
	$out = $screen->recover($ask, $hidden);
	screen($started === 1 && str_contains($out, 'Restart WebUI (11)') === !$works, 'the first password starts the WebUI');
	[$ask, $hidden] = terminal([AdministratorPasswordScreen::RESET], [SECRET . '2', SECRET . '2']);
	screen(str_contains($screen->recover($ask, $hidden), 'is set') && $started === 1, 'a reset leaves the running WebUI alone');
}

/* ---- menu, overview and options ---- */
screen(array_slice(ConsoleDashboard::OPTIONS, 0, 18) === ['Logout', 'Assign interfaces', 'Set interface IP address', 'WebUI and pairing',
	'Factory reset', 'Reboot', 'Power off', 'Ping host', 'Maintenance shell', 'Packet filter states', 'Filter logs', 'Restart WebUI',
	'Administration tools', 'Update system', 'Manage SSH', 'Restore configuration', 'Restart PHP-FPM', 'Fleet management']
	&& ConsoleDashboard::OPTIONS[18] === 'Administrator password' && count(ConsoleDashboard::OPTIONS) === 19, 'options 0 to 17 keep their numbers; 18 is appended');
$env = screenEnv();
$net = IfconfigFixture::collector(static fn(array $args): string => "em0: flags=1<UP> mtu 1500\n\tinet 192.0.2.1/24\n\tstatus: active\n");
$overview = new ConsoleOverview($env['store'], $net, static fn(): ?string => null, 'amd64',
	facts: new FakeSystemFacts(['machdep.bootmethod' => 'UEFI']), routes: new FakeNetworkFacts());
$snapshot = $overview->snapshot();
$board = new ConsoleDashboard();
$home = $board->home($snapshot, 80, 24, 0, [true, true, true, true, false, true, true, true, true, true, true, true, true, false, true, true, true, true, true]);
screen($snapshot['administrator'] === 'locked' && str_contains($home, 'Set administrator password: 18') && str_contains($home, '18  Administrator password')
	&& substr_count($home, "\n") < 24, 'the overview shows the locked state and option 18 on 80x24');
$narrow = $board->home($snapshot, 40, 24, 3);
screen(str_contains($narrow, '18  Administrator password') && !str_contains($narrow, 'Fleet management'), 'narrow menu page 4 carries option 18');
$env['screen']->firstBoot(...terminal([], [SECRET, SECRET]));
$home = $board->home($overview->snapshot(), 80, 24);
screen(str_contains($home, 'Admin password set') && !str_contains($home, 'NOT') && !str_contains($home, 'Set administrator password: 18'), 'the overview shows a set password');
$actions = new ConsoleActions(static fn() => null, static fn(): bool => false, null, '/nonexistent', $env['store']);
screen($actions->available(18) && $actions->prompt(18) === null && str_contains($actions->run(18), 'physical console'),
	'option 18 is available with a configuration and never acts through ConsoleActions');
screen(str_contains($board->home(['hostname' => 'h', 'uptime' => '0d', 'configuration' => 'Loaded', 'firmware' => 'UEFI', 'gateways' => [], 'interfaces' => [], 'fleet' => null,
	'administrator' => 'disabled'], 80, 24), 'Reset administrator: 18'), 'a disabled administrator is flagged');

echo "ConsoleAdminPasswordTest: $checks checks passed\n";
