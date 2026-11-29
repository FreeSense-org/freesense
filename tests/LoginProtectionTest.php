<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Automatic\DefaultRuleLogging;
use FreeSense\Firewall\Activation\FsFilterRuntime;
use FreeSense\Firewall\Automatic\LoginProtection;
use FreeSense\Firewall\Activation\PolicyPreview;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\System\ProgramAvailability;

/*
 * Login protection in the firewall engine (coordinator decision 2026-11-27): the pinned sshguard block rules sit right after
 * the loopback pass, and the `<sshguard>` table is externally owned (no refusal, never loaded or removed, out of the drift check).
 */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/FakePfFacts.php';

function lpCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

// ---- Rules -------------------------------------------------------------------------------------------------------------------
$guard = LoginProtection::fromInput(['ssh' => 2222, 'gui' => [443]]);
lpCheck($guard->render(new DefaultRuleLogging()) === "block drop in quick proto tcp from <sshguard> to (self) port 2222 label \"fs:sshguard\"\n"
	. "block drop in quick proto tcp from <sshguard> to (self) port 443 label \"fs:sshguard-gui\"\n", 'Pinned block rules: ' . $guard->render(new DefaultRuleLogging()));
lpCheck(str_contains(LoginProtection::fromInput(['ssh' => 22, 'gui' => [8443, 443, 8443]])->render(new DefaultRuleLogging(true)),
	"block drop in log quick proto tcp from <sshguard> to (self) port { 443 8443 } label"), 'Default-block logging and several GUI ports.');
foreach ([[], ['ssh' => 0, 'gui' => [443]], ['ssh' => 22, 'gui' => []], ['ssh' => 22, 'gui' => ['443']], ['gui' => [443], 'ssh' => 22], ['ssh' => 22, 'gui' => [70000]]] as $bad) {
	try {
		LoginProtection::fromInput($bad);
		lpCheck(false, 'Refused input accepted: ' . json_encode($bad));
	} catch (InvalidArgumentException) {
	}
}
$base = (new DefaultRuleLogging())->base() . "pass in quick on em1 all\n";
$inserted = $guard->insertInto($base, new DefaultRuleLogging());
$lines = explode("\n", $inserted);
lpCheck($lines[1] === PolicyPreview::LOOPBACK && str_contains($lines[2], 'fs:sshguard"') && str_contains($lines[3], 'fs:sshguard-gui') && $lines[4] === 'pass in quick on em1 all',
	"Blocks follow the loopback pass, before every permit:\n$inserted");

// Only when sshguard is installed, so an appliance without it compiles the same policy as before.
$doc = ConfigurationDocument::parse('<freesense format="2.0"><system><ssh><port>2222</port></ssh></system></freesense>');
lpCheck(LoginProtection::fromDocument($doc, new ProgramAvailability(static fn(): bool => false)) === null, 'No sshguard, no rules.');
$fromDoc = LoginProtection::fromDocument($doc, new ProgramAvailability(static fn(): bool => true));
lpCheck($fromDoc !== null && $fromDoc->input['ssh'] === 2222 && count($fromDoc->input['gui']) === 1, 'Ports from Admin Access.');

// The journal input carries the rules, so a confirmed generation replays the same text.
$rev = str_repeat('a', 64);
$candidate = SavedCandidate::fromInput($rev, $rev, ['lan' => null, 'rules' => [], 'nat' => null, 'login_protection' => ['ssh' => 2222, 'gui' => [443]]]);
lpCheck(str_contains($candidate->text, PolicyPreview::LOOPBACK . "\nblock drop in quick proto tcp from <sshguard> to (self) port 2222")
	&& $candidate->input()['login_protection'] === ['ssh' => 2222, 'gui' => [443]], 'Journal round trip: ' . $candidate->text);
$plain = SavedCandidate::fromInput($rev, $rev, ['lan' => null, 'rules' => [], 'nat' => null]);
lpCheck(!str_contains($plain->text, 'sshguard') && !array_key_exists('login_protection', $plain->input()), 'Without login protection the policy is unchanged.');

// The engine creates the table empty after a load: sshguard's backend fails on a table that is only referenced.
lpCheck(LoginProtection::CREATE_TABLE === ['-t', 'sshguard', '-T', 'add'], 'The table is created without members.');

// ---- Engine: the externally owned table --------------------------------------------------------------------------------------
$owned = 'fs20a_' . str_repeat('0', 24);
$facts = new FakePfFacts();
$facts->tables = [['name' => $owned, 'anchor' => '', 'flags' => ['const', 'active']], ['name' => 'sshguard', 'anchor' => '', 'flags' => ['active', 'referenced']]];
$runtime = new FsFilterRuntime(facts: $facts);
$flags = (new ReflectionMethod($runtime, 'tableFlags'))->invoke($runtime);
lpCheck(array_keys($flags) === [$owned], 'The sshguard table is left out of the readback: ' . json_encode($flags));
lpCheck(FsFilterRuntime::EXTERNAL_TABLES === ['sshguard', 'bogons', 'bogonsv6', 'virusprot'],
	'Only sshguard, the bogon lists and the connection rate table are externally owned.');
foreach ([[['name' => 'foreign', 'anchor' => '', 'flags' => ['active']]], [['name' => 'sshguard', 'anchor' => 'other', 'flags' => ['active']]]] as $tables) {
	$facts->tables = $tables;
	try {
		(new ReflectionMethod($runtime, 'tableFlags'))->invoke($runtime);
		lpCheck(false, 'A foreign table (or sshguard inside an anchor) must still be refused.');
	} catch (DomainException) {
	}
}
// The retirement path only ever sees tables from tableFlags, so `pfctl -t sshguard -T kill|flush` is never issued.
$source = (string)file_get_contents(dirname(__DIR__) . '/src/usr/local/FreeSense/lib/Firewall/Activation/FsFilterRuntime.php');
lpCheck(substr_count($source, "'-T', 'kill'") === 1 && !str_contains($source, "'flush'"), 'The engine removes tables only through the owned retirement path.');
echo "LoginProtectionTest OK\n";
