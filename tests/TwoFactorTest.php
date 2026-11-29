<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Two-factor authentication: RFC vectors, replay, window, recovery codes, sign-in, privileges, SSH files, console. */
use FreeSense\Auth\Accounts\{AccountRefused,BcryptHasher,PrivilegeHolder};
use FreeSense\Auth\{LoginThrottle,PasswordSignIn,SessionKeys,SignInRefused};
use FreeSense\Auth\TwoFactor\{ClockStatus,RecoveryCodes,Totp,TwoFactor,TwoFactorAccounts,TwoFactorAdministration,TwoFactorSettings};
use FreeSense\Config\ConfigurationStore;
use FreeSense\Console\TwoFactorScreen;
use FreeSense\Http\Accounts\{TwoFactorForm,TwoFactorView};
use FreeSense\Http\{FormError,RestApiAccess};
use FreeSense\System\CommandOutput;
use FreeSense\System\Ssh\{SshdConfig,SshTwoFactorPlan,SshTwoFactorService};

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$checks = 0;
function verify(bool $result, string $message): void {
	global $checks;
	$checks++;
	if (!$result) throw new RuntimeException($message);
}
function thrown(Closure $fn): ?Throwable { try { $fn(); } catch (Throwable $error) { return $error; } return null; }
const NOW = 1_800_000_000;

function environment(): array {
	$directory = realpath(sys_get_temp_dir()) . '/fs-2fa-' . bin2hex(random_bytes(6));
	mkdir($directory, 0700);
	file_put_contents($directory . '/config.xml', file_get_contents(__DIR__ . '/fixtures/accounts/pinned-config.xml'));
	chmod($directory . '/config.xml', 0600);
	$store = new ConfigurationStore($directory);
	$log = new ArrayObject();
	$service = new PasswordSignIn($store, new BcryptHasher(4), new LoginThrottle($directory), new SessionKeys($directory),
		static function (string $line) use ($log): void { $log[] = $line; });
	return ['dir' => $directory, 'store' => $store, 'service' => $service, 'log' => $log];
}
function code(string $secret, int $time): string {
	$totp = new Totp();
	return $totp->code(Totp::decode($secret), intdiv($time, Totp::STEP));
}
function enrol(array $env, string $user, int $time): array {
	$factors = new TwoFactor($env['dir']);
	return $env['store']->editDocument(function (DOMDocument $doc) use ($factors, $user, $time): array {
		$begin = $factors->begin($doc, $user, $time);
		$codes = $factors->confirm($doc, $user, code($begin['secret'], $time), $time);
		return [$begin['secret'], $codes];
	});
}
function accounts(array $env): TwoFactorAccounts { return new TwoFactorAccounts($env['store']->document()); }
function login(array $env, string $user, string $password, int $now, string $code = ''): array {
	try {
		return $env['service']->login($user, $password, '203.0.113.5', $now, $code);
	} catch (SignInRefused $refused) {
		return ['refused' => $refused->reason, 'message' => $refused->getMessage()];
	}
}

// ---- RFC 6238 appendix B -------------------------------------------------------------------------------------------
$totp = new Totp();
$vectors = [59 => ['94287082', '46119246', '90693936'], 1111111109 => ['07081804', '68084774', '25091201'],
	1111111111 => ['14050471', '67062674', '99943326'], 1234567890 => ['89005924', '91819424', '93441116'],
	2000000000 => ['69279037', '90698825', '38618901'], 20000000000 => ['65353130', '77737706', '47863826']];
$keys = ['sha1' => '12345678901234567890', 'sha256' => '12345678901234567890123456789012',
	'sha512' => '1234567890123456789012345678901234567890123456789012345678901234'];
foreach ($vectors as $time => $expected) {
	foreach (array_keys($keys) as $i => $algorithm) {
		verify($totp->code($keys[$algorithm], intdiv($time, 30), $algorithm, 8) === $expected[$i], "RFC 6238 $algorithm at $time");
	}
}
verify(Totp::base32('12345678901234567890') === 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ' && Totp::decode('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ') === '12345678901234567890', 'base32');
$secret = $totp->newSecret();
verify(preg_match('/\A[A-Z2-7]{32}\z/', $secret) === 1 && $secret !== $totp->newSecret(), 'A new secret is 160 random bits.');
verify($totp->uri($secret, 'admin', 'fw.home.arpa') === "otpauth://totp/FreeSense:admin%40fw.home.arpa?secret=$secret&issuer=FreeSense", 'otpauth URI');

// ---- Window ---------------------------------------------------------------------------------------------------------
foreach ([[-60, false], [-30, true], [0, true], [30, true], [60, false]] as [$offset, $accepted]) {
	verify(($totp->match($secret, code($secret, NOW + $offset), NOW) !== null) === $accepted, "Window of one step at $offset seconds");
}
verify($totp->match($secret, code($secret, NOW - 60), NOW, 2) !== null && $totp->match($secret, code($secret, NOW - 30), NOW, 0) === null, 'Configured tolerance');
verify($totp->match($secret, '12345', NOW) === null && $totp->match($secret, 'abcdef', NOW) === null, 'Only six digits are a code.');

// ---- Enrolment, replay, recovery codes, lock ------------------------------------------------------------------------
$env = environment();
$factors = new TwoFactor($env['dir']);
$verifyCode = static fn(string $code, int $now): ?string => $env['store']->editDocument(
	fn(DOMDocument $doc): ?string => $factors->verify($doc, 'admin', $code, $now));
$pending = $env['store']->editDocument(fn(DOMDocument $doc): array => $factors->begin($doc, 'admin', NOW));
verify(!accounts($env)->enrolled('admin'), 'Nothing is active before the first valid code.');
verify($env['store']->editDocument(fn(DOMDocument $doc) => $factors->confirm($doc, 'admin', '000000', NOW)) === null || code($pending['secret'], NOW) === '000000',
	'A wrong first code does not activate.');
$codes = $env['store']->editDocument(fn(DOMDocument $doc) => $factors->confirm($doc, 'admin', code($pending['secret'], NOW), NOW));
verify(is_array($codes) && count($codes) === 10 && accounts($env)->enrolled('admin') && accounts($env)->recoveryRemaining('admin') === 10, 'Enrolled with ten recovery codes.');
$xml = file_get_contents($env['dir'] . '/config.xml');
foreach ($codes as $recovery) {
	verify(!str_contains($xml, $recovery) && !str_contains($xml, str_replace('-', '', $recovery)), 'Recovery codes are stored hashed.');
}
$secret = $pending['secret'];
verify($verifyCode(code($secret, NOW), NOW) === null, 'The code that confirmed the enrolment cannot be used again.');
verify($verifyCode(code($secret, NOW + 90), NOW + 90) === 'totp', 'A fresh code is accepted.');
verify($verifyCode(code($secret, NOW + 90), NOW + 90) === null && $verifyCode(code($secret, NOW + 90), NOW + 100) === null, 'Replay is refused.');
verify($verifyCode(strtolower(str_replace('-', ' ', $codes[0])), NOW + 90) === 'recovery' && accounts($env)->recoveryRemaining('admin') === 9, 'A recovery code works, any spelling.');
verify($verifyCode($codes[0], NOW + 90) === null, 'A recovery code works once.');
$env['store']->editDocument(function (DOMDocument $doc): void { (new TwoFactorSettings(failures: 3, lockMinutes: 2))->store($doc); });
for ($i = 0; $i < 3; $i++) $verifyCode('999999', NOW + 200);
verify($verifyCode(code($secret, NOW + 200), NOW + 200) === null, 'Wrong codes lock the account codes.');
verify($verifyCode(code($secret, NOW + 400), NOW + 400) === 'totp', 'The lock ends.');
verify((fileperms($env['dir'] . '/two-factor-state.json') & 07777) === 0600, 'The replay state is private.');
$env['store']->editDocument(function (DOMDocument $doc): void { (new TwoFactorSettings())->store($doc); });
verify(!str_contains(file_get_contents($env['dir'] . '/config.xml'), '<twofactor'), 'Default settings leave no section.');

// ---- Sign-in ----------------------------------------------------------------------------------------------------------
$env = environment();
$session = login($env, 'admin', 'fixture-admin-pass', NOW);
verify(isset($session['token']), 'A user without it signs in as before.');
[$secret, $codes] = enrol($env, 'admin', NOW);
$sessions = static fn(): int => (int)(new DOMXPath($env['store']->document()))->evaluate('count(/freesense/restapi/apitoken[session])');
$before = $sessions();
$answer = login($env, 'admin', 'fixture-admin-pass', NOW + 60);
verify(($answer['refused'] ?? '') === 'second_factor_required' && $sessions() === $before, 'No session after the password alone.');
verify(count($env['log']) === 0, 'Asking for the code is not a failure.');
$wrong = login($env, 'admin', 'wrong-password', NOW + 60, code($secret, NOW + 60));
$bad = login($env, 'admin', 'fixture-admin-pass', NOW + 60, '000000');
$unknown = login($env, 'nobody', 'x', NOW + 60, '000000');
verify($wrong === $bad && $bad === $unknown && $wrong['refused'] === 'invalid_credentials', 'A refused attempt with a code never says which part was wrong.');
verify(count(preg_grep('~^/index\.php: webConfigurator authentication error for user \'unknown\' from: 203\.0\.113\.5$~', (array)$env['log'])) === 3, 'sshguard lines');
verify(!str_contains(implode("\n", (array)$env['log']), $secret) && !str_contains(implode("\n", (array)$env['log']), 'fixture-admin-pass'), 'No secrets in the log.');
$signed = login($env, 'admin', 'fixture-admin-pass', NOW + 60, code($secret, NOW + 60));
verify(isset($signed['token']) && $sessions() === $before + 1, 'Both factors give a session.');
verify((login($env, 'admin', 'fixture-admin-pass', NOW + 60, code($secret, NOW + 60))['refused'] ?? '') === 'invalid_credentials', 'A used code signs nobody in.');
$recovered = login($env, 'admin', 'fixture-admin-pass', NOW + 60, $codes[3]);
verify(isset($recovered['token']) && $recovered['recoveryLeft'] === 9, 'A recovery code signs in once.');
verify(!str_contains(json_encode([$signed, $recovered]), $secret), 'A session answer never carries the secret.');

// ---- Required: enrol at the next sign-in --------------------------------------------------------------------------------
$env = environment();
$env['store']->editDocument(function (DOMDocument $doc): void { (new TwoFactorAccounts($doc))->mark('group', 'admins', true); });
verify(accounts($env)->required('admin') && accounts($env)->requiringGroups('admin') === ['admins'], 'Required through a group.');
$first = login($env, 'admin', 'fixture-admin-pass', NOW);
verify(isset($first['enrolment']['secret'], $first['enrolment']['uri']) && !isset($first['token']), 'The first answer offers enrolment, no session.');
verify(login($env, 'admin', 'fixture-admin-pass', NOW + 5)['enrolment']['secret'] === $first['enrolment']['secret'], 'The pending secret stays for the retry.');
verify((login($env, 'admin', 'fixture-admin-pass', NOW, '000000')['refused'] ?? '') === 'invalid_credentials' && !accounts($env)->enrolled('admin'), 'A wrong code does not enrol.');
$done = login($env, 'admin', 'fixture-admin-pass', NOW + 10, code($first['enrolment']['secret'], NOW + 10));
verify(isset($done['token']) && count($done['recoveryCodes']) === 10 && accounts($env)->enrolled('admin'), 'The first code enrols and signs in.');
verify((login($env, 'admin', 'wrong', NOW)['refused'] ?? '') === 'invalid_credentials', 'A wrong password never offers enrolment.');

// ---- Plain HTTP port ----------------------------------------------------------------------------------------------------
foreach (TwoFactorForm::cases() as $form) {
	if (!str_contains($form->path(), '/session/')) continue;
	$refusal = RestApiAccess::plainRefusal(['HTTP_X_FREESENSE_LISTENER' => FreeSense\System\RestApi\RestApiListeners::HTTP_ID, 'REQUEST_URI' => $form->path()]);
	verify($refusal !== null && $refusal->packet()['status'] === 403, 'The plain HTTP port refuses ' . $form->value);
}
foreach (TwoFactorForm::cases() as $form) {
	verify(isset($form->schema()['fields']) && FreeSense\Http\ManagementRouter::systemCommands()[$form->value] === $form, 'Registered ' . $form->value);
	if (isset($form->schema()['fields']['password'])) verify(str_starts_with($form->path(), '/api/v1/session/'), 'Passwords only under /session/: ' . $form->value);
}

// ---- Self-service commands -------------------------------------------------------------------------------------------------
$env = environment();
$session = login($env, 'admin', 'fixture-admin-pass', time());
$identity = FreeSense\Auth\ApiIdentity::authenticate($env['store']->document(), 'Bearer ' . $session['token'], time());
$authorize = static fn(DOMDocument $doc) => $identity;
$run = static function (TwoFactorForm $form, array $values, int $now) use ($env, $authorize): array {
	try {
		return $form->execute($env['store'], $values, $authorize, '203.0.113.5', $env['service'], null, static fn(): bool => false, $now);
	} catch (FormError $error) {
		return ['error' => $error->reason, 'fields' => $error->fields];
	}
};
$now = time();
verify(isset($run(TwoFactorForm::Begin, ['password' => 'nope'], $now)['fields']['password']), 'Setting up asks for the password.');
$begin = $run(TwoFactorForm::Begin, ['password' => 'fixture-admin-pass'], $now);
verify(isset($begin['secret'], $begin['uri']) && $begin['clockSynchronised'] === false, 'Begin returns the secret and the clock warning.');
verify(isset($run(TwoFactorForm::Confirm, ['code' => '000000'], $now)['fields']['code']), 'A wrong confirmation is refused.');
$confirmed = $run(TwoFactorForm::Confirm, ['code' => code($begin['secret'], $now)], $now);
verify(count($confirmed['recoveryCodes']) === 10 && accounts($env)->enrolled('admin'), 'Confirm turns it on.');
verify(($run(TwoFactorForm::Begin, ['password' => 'fixture-admin-pass'], $now)['error'] ?? '') === 'already_enabled', 'The secret is not shown again.');
$view = TwoFactorView::account($env['store']->document(), $identity, new ClockStatus(static fn(): CommandOutput => new CommandOutput(0, "leap=11\n")))->packet();
verify($view['body']['data']['enrolled'] === true && $view['body']['data']['clockSynchronised'] === false && !str_contains(json_encode($view), $begin['secret']), 'The own state has no secret.');
verify((new ClockStatus(static fn(): CommandOutput => new CommandOutput(0, "leap=00\n")))->synchronised() === true, 'A synchronised clock.');
$new = $run(TwoFactorForm::Recovery, ['password' => 'fixture-admin-pass', 'code' => code($begin['secret'], $now + 30)], $now + 30);
verify(count($new['recoveryCodes']) === 10 && $new['recoveryCodes'] !== $confirmed['recoveryCodes'], 'New recovery codes.');
verify(isset($run(TwoFactorForm::Disable, ['password' => 'fixture-admin-pass', 'code' => $confirmed['recoveryCodes'][0]], $now)['fields']['code']), 'Old recovery codes stop working.');
$env['store']->editDocument(function (DOMDocument $doc): void { (new TwoFactorAccounts($doc))->mark('user', 'admin', true); });
verify(($run(TwoFactorForm::Disable, ['password' => 'fixture-admin-pass', 'code' => $new['recoveryCodes'][0]], $now)['error'] ?? '') === 'required', 'A required user cannot turn it off.');
$env['store']->editDocument(function (DOMDocument $doc): void { (new TwoFactorAccounts($doc))->mark('user', 'admin', false); });
$off = $run(TwoFactorForm::Disable, ['password' => 'fixture-admin-pass', 'code' => $new['recoveryCodes'][1]], $now);
verify(isset($off['message']) && !accounts($env)->enrolled('admin') && !str_contains(file_get_contents($env['dir'] . '/config.xml'), $begin['secret']), 'Turned off and the secret removed.');

// ---- Administrator actions and privileges ------------------------------------------------------------------------------
$env = environment();
[$secret] = enrol($env, 'admin', NOW);
enrol($env, 'ops', NOW);
$administration = new TwoFactorAdministration($env['store']);
$root = new PrivilegeHolder('admin', '0', ['page-all']);
$manager = new PrivilegeHolder('ops', '2000', ['page-system-usermanager', 'page-dashboard-all', 'user-shell-access']);
$nobody = new PrivilegeHolder('ops', '2000', ['page-dashboard-all']);
$edit = static fn(Closure $work) => $env['store']->editDocument($work);
verify(thrown(fn() => $edit(fn(DOMDocument $d) => $administration->reset($nobody, $d, 'ops'))) instanceof AccountRefused, 'No user management privilege, no reset.');
verify(thrown(fn() => $edit(fn(DOMDocument $d) => $administration->reset($manager, $d, 'admin'))) instanceof AccountRefused, 'A manager cannot reset an administrator.');
verify(thrown(fn() => $edit(fn(DOMDocument $d) => $administration->mark($manager, $d, 'admin', true))) instanceof AccountRefused, 'Nor require it from one.');
verify(thrown(fn() => $edit(fn(DOMDocument $d) => $administration->save($manager, $d, new TwoFactorSettings(window: 3), [], []))) instanceof AccountRefused, 'Global settings need all pages.');
verify(thrown(fn() => $administration->overview($nobody, $env['store']->document(), true)) instanceof AccountRefused, 'The settings page needs the privilege.');
foreach (['all', 'admins'] as $group) {
	$before = file_get_contents($env['dir'] . '/config.xml');
	verify(thrown(fn() => $edit(fn(DOMDocument $d) => $administration->save($manager, $d, TwoFactorSettings::fromDocument($d), [], [$group]))) instanceof AccountRefused
		&& file_get_contents($env['dir'] . '/config.xml') === $before, "A delegate cannot require it through the group $group, which holds an administrator.");
}
$session = login($env, 'admin', 'fixture-admin-pass', NOW + 60, code($secret, NOW + 60));
$edit(fn(DOMDocument $d) => $administration->reset($root, $d, 'ops'));
verify(!accounts($env)->enrolled('ops') && accounts($env)->enrolled('admin'), 'Reset removes one user only.');
$edit(fn(DOMDocument $d) => $administration->save($root, $d, new TwoFactorSettings(window: 2, recoveryCodes: 8, sshAfterKey: true), ['ops'], ['admins']));
$settings = TwoFactorSettings::fromDocument($env['store']->document());
verify($settings->window === 2 && $settings->recoveryCodes === 8 && $settings->sshAfterKey, 'Settings stored.');
verify(accounts($env)->marked('user', 'ops') && accounts($env)->marked('group', 'admins'), 'Requirements stored.');
$env['store']->editDocument(function (DOMDocument $doc): void {
	$path = new DOMXPath($doc);
	$system = $path->query('/freesense/system')->item(0);
	foreach (iterator_to_array($path->query('ssh', $system)) as $old) $system->removeChild($old);
	$system->appendChild($doc->createElement('ssh'))->appendChild($doc->createElement('enable'))->textContent = 'enabled';
	(new TwoFactorAccounts($doc))->disable('admin');
	(new TwoFactorAccounts($doc))->mark('group', 'admins', false);
});
$answer = $edit(fn(DOMDocument $d) => $administration->mark($root, $d, 'admin', true));
verify(str_contains(implode(' ', $answer['warnings'] ?? []), 'SSH password sign-in is off for admin'), 'Locking an administrator out of SSH passwords is said.');
$edit(function (DOMDocument $d): void { (new TwoFactorAccounts($d))->mark('user', 'admin', false); (new TwoFactorAccounts($d))->mark('group', 'admins', true); });
$overview = $administration->overview($root, $env['store']->document(), true);
verify(!str_contains(json_encode($overview), $secret) && !str_contains(json_encode($overview), 'recovery"'), 'The settings page carries no secrets.');
verify(TwoFactorForm::Settings->schema()['fields']['window']['max'] === 3, 'Bounded settings.');

// ---- Rendered SSH configuration --------------------------------------------------------------------------------------------
$document = static function (string $mode, bool $afterKey, array $users) use ($env): DOMDocument {
	$doc = new DOMDocument();
	$doc->preserveWhiteSpace = false;
	$doc->loadXML('<freesense><system><ssh><enable>enabled</enable><sshdkeyonly>' . $mode . '</sshdkeyonly></ssh>'
		. ($afterKey ? '<twofactor><sshkey/></twofactor>' : '') . implode('', $users) . '</system></freesense>');
	return $doc;
};
$user = static fn(string $name, string $uid, bool $enrolled, bool $required = false): string => "<user><name>$name</name><uid>$uid</uid>"
	. ($enrolled ? '<totp><secret>GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ</secret></totp>' : '') . ($required ? '<totprequired/>' : '') . '</user>';
$people = [$user('admin', '0', true), $user('ops', '2000', false, true), $user('plain', '2001', false)];
$plan = SshTwoFactorPlan::fromDocument($document('disabled', false, $people), true);
$match = $plan->match();
verify(str_contains($match, "Match User admin,root\n\tPAMServiceName freesense-sshd-2fa\n\tPasswordAuthentication no\n\tKbdInteractiveAuthentication yes\n\tAuthenticationMethods publickey keyboard-interactive:pam\n"), 'Enrolled users, and root with the UID 0 administrator.');
verify(str_contains($match, "Match User ops\n\tPasswordAuthentication no\n\tKbdInteractiveAuthentication no\n\tAuthenticationMethods publickey\n") && !str_contains($match, 'plain'), 'Required but not enrolled has no password login; others are not named.');
verify(str_contains(SshTwoFactorPlan::fromDocument($document('disabled', true, $people), true)->match(), 'AuthenticationMethods publickey,keyboard-interactive:pam keyboard-interactive:pam'), 'Code after key.');
verify(str_contains(SshTwoFactorPlan::fromDocument($document('both', false, $people), true)->match(), "freesense-sshd-2fa\n\tPasswordAuthentication no\n\tKbdInteractiveAuthentication yes\n\tAuthenticationMethods publickey,keyboard-interactive:pam\n"), 'Key and password mode.');
verify(SshTwoFactorPlan::fromDocument($document('enabled', false, $people), true)->match() === null, 'Keys only without the setting changes nothing.');
verify(str_contains(SshTwoFactorPlan::fromDocument($document('enabled', true, $people), true)->match(), 'PAMServiceName freesense-sshd-code'), 'Keys only with the setting asks the code alone.');
$missing = SshTwoFactorPlan::fromDocument($document('disabled', false, $people), false);
verify($missing->secrets === [] && str_contains($missing->match(), "Match User admin,ops,root\n\tPasswordAuthentication no"), 'Without the module, password logins are refused, not unprotected.');
$pam = $plan->pam();
verify($pam['/usr/local/etc/pam.d/freesense-sshd-2fa'] === "# Managed by FreeSense (System > User Manager > Two-Factor). Changes made here are overwritten.\n"
	. "auth		required	/usr/local/lib/pam_google_authenticator.so	secret=/etc/ssh/totp/\${USER} user=root\nauth		include		sshd\naccount		include		sshd\nsession		include		sshd\npassword	include		sshd\n", 'PAM service with password');
verify(!str_contains($pam['/usr/local/etc/pam.d/freesense-sshd-code'], "auth		include") && !str_contains(implode($pam), 'nullok'), 'Code-only service; never nullok.');
verify(str_contains(SshdConfig::render($plan->sshd), "Include /etc/ssh/sshd_config\nInclude /etc/ssh/sshd_config.freesense_totp\n"), 'The FreeSense file includes the Match file.');

// Files on disk
$sandbox = $env['dir'] . '/root';
mkdir($sandbox . '/usr/local/lib', 0755, true);
touch($sandbox . '/usr/local/lib/pam_google_authenticator.so');
$calls = new ArrayObject();
$reject = new ArrayObject([false]);
$service = new SshTwoFactorService(static function (array $argv) use ($calls, $reject): CommandOutput {
	$calls[] = implode(' ', array_slice($argv, 0, 3));
	return new CommandOutput($argv[0] === '/usr/sbin/sshd' && $reject[0] ? 1 : 0, '');
}, $sandbox);
$none = $document('disabled', false, [$user('plain', '2001', false)]);
$service->apply($none);
verify(!is_dir($sandbox . '/etc') && count($calls) === 0, 'Nothing is created while nobody uses it.');
$service->apply($document('disabled', false, $people));
$file = $sandbox . '/etc/ssh/totp/admin';
verify((fileperms($sandbox . '/etc/ssh/totp') & 07777) === 0700 && (fileperms($file) & 07777) === 0400, 'Secret files are private.');
verify(file_get_contents($file) === "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n\" RATE_LIMIT 3 30\n\" WINDOW_SIZE 3\n\" DISALLOW_REUSE\n\" TOTP_AUTH\n" && is_file($sandbox . '/etc/ssh/totp/root'), 'Secret file content.');
verify(in_array('/usr/sbin/sshd -t -f', (array)$calls, true) && in_array('/usr/sbin/service sshd restart', (array)$calls, true), 'Checked, then restarted the first time.');
chmod($file, 0600);
file_put_contents($file, str_replace('" DISALLOW_REUSE', '" DISALLOW_REUSE 12345', file_get_contents($file)));
$calls->exchangeArray([]);
$service->apply($document('disabled', false, $people));
verify(str_contains(file_get_contents($file), '12345') && count($calls) === 0, 'The module state of an unchanged secret is kept, without a reload.');
$reject[0] = true;
$match = file_get_contents($sandbox . SshTwoFactorPlan::MATCH_FILE);
verify(thrown(fn() => $service->apply($document('both', false, $people))) !== null && file_get_contents($sandbox . SshTwoFactorPlan::MATCH_FILE) === $match, 'A refused configuration is put back.');
$reject[0] = false;
$service->apply($none);
verify(!is_file($file) && !is_file($sandbox . SshTwoFactorPlan::MATCH_FILE) && !is_file($sandbox . '/usr/local/etc/pam.d/freesense-sshd-2fa'), 'Everything is removed again.');

// ---- Console ------------------------------------------------------------------------------------------------------------------
$env = environment();
enrol($env, 'admin', NOW);
$env['store']->editDocument(function (DOMDocument $doc): void { (new TwoFactorAccounts($doc))->mark('group', 'admins', true); });
$screen = new TwoFactorScreen($env['store']);
verify($screen->users() === ['admin'], 'The console lists the users.');
verify(str_starts_with($screen->run(static fn(): string => ''), 'Cancelled') && accounts($env)->enrolled('admin'), 'Cancel keeps it.');
$replies = ['1', 'DISABLE'];
$asked = [];
$result = $screen->run(static function (string $prompt) use (&$replies, &$asked): string { $asked[] = $prompt; return array_shift($replies); });
verify(str_contains($asked[1], 'admins') && !accounts($env)->enrolled('admin') && !accounts($env)->required('admin'), 'The console turns it off and lifts the requirement: ' . $result);

// ---- Keys only with a code: sshd must let the UID 0 logins finish (prohibit-password would refuse them) ---------------------------
$match = SshTwoFactorPlan::fromDocument($document('enabled', true, $people), true)->match();
verify(str_contains($match, "AuthenticationMethods publickey,keyboard-interactive:pam\n\tPermitRootLogin yes\n"), 'admin and root may finish with the code.');
verify(!str_contains(SshTwoFactorPlan::fromDocument($document('enabled', true, [$user('ops', '2000', true)]), true)->match(), 'PermitRootLogin'), 'Only a UID 0 block says so.');
foreach (['disabled', 'both'] as $mode) {
	verify(!str_contains((string)SshTwoFactorPlan::fromDocument($document($mode, true, $people), true)->match(), 'PermitRootLogin'), "Unchanged in $mode mode.");
}

// ---- A name with a leading dot is protected like any other; one SSH cannot express is refused ----------------------------------------
$dot = SshTwoFactorPlan::fromDocument($document('disabled', false, [$user('.dot', '2002', false, true)]), true);
verify(str_contains((string)$dot->match(), "Match User .dot\n\tPasswordAuthentication no"), 'A required .dot user has no password login.');
$env = environment();
$env['store']->editDocument(function (DOMDocument $doc): void {
	(new DOMXPath($doc))->query("/freesense/system/user[name='ops']/name")->item(0)->textContent = 'o p';
});
verify(thrown(fn() => $env['store']->editDocument(fn(DOMDocument $d) => (new TwoFactorAdministration($env['store']))->mark($root, $d, 'o p', true))) instanceof AccountRefused,
	'A requirement SSH cannot express is refused.');

// ---- A refused or failed apply fails closed, is remembered and is retried ---------------------------------------------------------
$box = $env['dir'] . '/closed';
mkdir($box . '/usr/local/lib', 0755, true);
touch($box . '/usr/local/lib/pam_google_authenticator.so');
$state = new ArrayObject(['full' => false, 'reload' => 0, 'calls' => []]);
$strict = new SshTwoFactorService(static function (array $argv) use ($state, $box): CommandOutput {
	$state['calls'] = [...$state['calls'], implode(' ', $argv)];
	if ($argv[0] === '/usr/sbin/sshd') {
		// An sshd that does not take PAMServiceName inside Match.
		return new CommandOutput(!$state['full'] && str_contains((string)@file_get_contents($box . SshTwoFactorPlan::MATCH_FILE), 'PAMServiceName') ? 255 : 0, '');
	}
	return new CommandOutput(($argv[2] ?? '') === 'reload' || ($argv[2] ?? '') === 'restart' ? $state['reload'] : 0, '');
}, $box);
verify($strict->applied() && $strict->tryApply($document('disabled', false, $people)) !== null && !$strict->applied(), 'The refusal is reported and remembered.');
$written = file_get_contents($box . SshTwoFactorPlan::MATCH_FILE);
verify(str_contains($written, "Match User admin,root,ops\n\tPasswordAuthentication no\n\tKbdInteractiveAuthentication no\n\tAuthenticationMethods publickey\n")
	&& !str_contains($written, 'PAMServiceName'), 'Password sign-in is off for the accounts concerned.');
$state['full'] = true;
$state['reload'] = 1;
verify($strict->tryApply($document('disabled', false, $people)) !== null && !$strict->applied(), 'A failed reload is not success.');
$state['reload'] = 0;
$state['calls'] = [];
verify($strict->tryApply($document('disabled', false, $people)) === null && $strict->applied()
	&& in_array('/usr/sbin/service sshd reload', $state['calls'], true), 'The next apply retries the reload and clears the state.');

// With "Code after SSH key" a key alone would still sign in: the accounts concerned get no SSH login at all instead.
foreach (['disabled', 'enabled', 'both'] as $mode) {
	$state['full'] = false;
	verify($strict->tryApply($document($mode, true, $people)) !== null, "The refusal is reported in $mode mode.");
	$written = (string)@file_get_contents($box . SshTwoFactorPlan::MATCH_FILE);
	verify(str_ends_with($written, "\nMatch User admin,root,ops\n\tDenyUsers admin root ops\n"), "No login without the code in $mode mode, and nobody else is named: $written");
}
$state['full'] = true;
verify($strict->tryApply($document('disabled', true, $people)) === null && !str_contains((string)file_get_contents($box . SshTwoFactorPlan::MATCH_FILE), 'DenyUsers'),
	'The refusal ends when the files apply again.');
// The console lifts the requirement: even when sshd keeps refusing, that account is never refused afterwards.
$broken = new ArrayObject(['all' => false]);
$stuck = new SshTwoFactorService(static fn(array $argv): CommandOutput => new CommandOutput($argv[0] === '/usr/sbin/sshd'
	&& ($broken['all'] || str_contains((string)@file_get_contents($box . SshTwoFactorPlan::MATCH_FILE), 'PAMServiceName')) ? 255 : 0, ''), $box);
$stuck->tryApply($document('both', true, $people));
verify(str_contains((string)file_get_contents($box . SshTwoFactorPlan::MATCH_FILE), 'DenyUsers admin root ops'), 'Refused before the console is used.');
$broken['all'] = true;
$stuck->tryApply($document('disabled', true, [$user('ops', '2000', true)]));
$written = (string)@file_get_contents($box . SshTwoFactorPlan::MATCH_FILE);
verify(!str_contains($written, 'admin') && str_contains($written, 'DenyUsers ops'), "A recovered account is not refused: $written");
$stuck->tryApply($document('disabled', true, [$user('plain', '2005', false)]));
verify(!is_file($box . SshTwoFactorPlan::MATCH_FILE), 'With no two-factor account left nobody is refused.');

// ---- A requirement set while the password is checked still counts ------------------------------------------------------------
$env = environment();
$racing = new class($env['store']) implements FreeSense\Auth\Accounts\PasswordHasher {
	public function __construct(private ConfigurationStore $store) {}
	public function hash(string $password): string { return (new BcryptHasher(4))->hash($password); }
	public function verify(string $password, string $hash): bool {
		$this->store->editDocument(static function (DOMDocument $doc): void { (new TwoFactorAccounts($doc))->mark('user', 'admin', true); });
		return (new BcryptHasher(4))->verify($password, $hash);
	}
};
$env['service'] = new PasswordSignIn($env['store'], $racing, new LoginThrottle($env['dir']), new SessionKeys($env['dir']));
verify(!isset(login($env, 'admin', 'fixture-admin-pass', NOW)['token']), 'No session without the newly required second factor.');

// ---- Repeated locks grow, and the state goes with the account -------------------------------------------------------------------
$env = environment();
$lockState = new FreeSense\Auth\TwoFactor\TwoFactorState($env['dir']);
for ($i = 0; $i < 3; $i++) $lockState->failure('admin', NOW, 3, 300);
verify($lockState->locked('admin', NOW + 299) && !$lockState->locked('admin', NOW + 301), 'The first lock lasts as set.');
for ($i = 0; $i < 3; $i++) $lockState->failure('admin', NOW + 400, 3, 300);
verify($lockState->locked('admin', NOW + 400 + 599) && !$lockState->locked('admin', NOW + 400 + 601), 'The second lock lasts twice as long.');
$lockState->useStep('admin', 1);
for ($i = 0; $i < 3; $i++) $lockState->failure('admin', NOW + 2000, 3, 300);
verify(!$lockState->locked('admin', NOW + 2000 + 301), 'An accepted code starts over.');

echo "TwoFactorTest passed ($checks checks).\n";
