<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Run only inside the transient router VNET created by firewall-traffic.sh. */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Activation\FsFilterRuntime;
use FreeSense\Firewall\Activation\FsFilterSyntax;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\System\CommandOutput;

require dirname(__DIR__, 2) . '/src/usr/local/FreeSense/autoload.php';

function requireRuntime(bool $result, string $message): void {
	if (!$result) {
		throw new RuntimeException($message);
	}
}

function refusedRuntime(callable $operation, string $exception, string $reason = ''): void {
	try {
		$operation();
	} catch (Throwable $error) {
		requireRuntime($error instanceof $exception, 'Unexpected error class: ' . $error->getMessage());
		requireRuntime(str_contains($error->getMessage(), $reason), 'Unexpected refusal reason: ' . $error->getMessage());
		return;
	}
	throw new RuntimeException('The native adapter accepted an invalid transition.');
}

function pfLab(array $args, bool $success = true): string {
	$result = CommandOutput::read(['/sbin/pfctl', '-q', ...$args], 65536);
	requireRuntime(($result->exitCode === 0) === $success, 'Unexpected pfctl result in the VNET fixture.');
	return $result->stdout;
}

function pfFixture(string $contents, array $args, bool $success = true): void {
	(new FsFilterSyntax())->staged($contents, static fn (string $path): string => pfLab([...$args, '-f', $path], $success));
}

function candidateRuntime(string $lan, string $wan, bool $nat): SavedCandidate {
	$xml = '<freesense format="2.0"><interfaces><lan><enable/><if>' . $lan . '</if>'
		. '<ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan><wan><enable/><if>' . $wan
		. '</if></wan></interfaces><firewall><rule id="11111111111111111111111111111111" enabled="true" '
		. 'action="pass" source="192.0.2.2" destination="any"/></firewall>'
		. ($nat ? '<nat><outbound><mode>automatic</mode></outbound></nat>' : '') . '</freesense>';
	return SavedCandidate::fromDocument(ConfigurationDocument::parse($xml));
}

requireRuntime(PHP_OS === 'FreeBSD' && trim(CommandOutput::read(['/sbin/sysctl', '-n', 'security.jail.jailed'])->stdout) === '1'
	&& preg_match('/^fspt_[A-Za-z0-9]{8}_router$/D', gethostname()) === 1 && $argc === 4
	&& in_array($argv[1], ['bootstrap', 'reload'], true)
	&& preg_match('/^epair[0-9]+a$/D', $argv[2]) === 1 && preg_match('/^epair[0-9]+a$/D', $argv[3]) === 1,
	'Use the opt-in FreeBSD VNET launcher.');

$runtime = new FsFilterRuntime();
$expected = static fn (SavedCandidate $candidate): array => $runtime->withPrepared($candidate, static fn(array $native): array => $native);
$load = static fn (SavedCandidate $candidate, array $before, bool $enable = false): array => $runtime->withPrepared($candidate,
	static fn(array $native, callable $activate): array => $activate($before, $enable));
$filter = candidateRuntime($argv[2], $argv[3], false);
$nat = candidateRuntime($argv[2], $argv[3], true);
$filtered = $expected($filter);
$translated = $expected($nat);
requireRuntime($filtered['filter_sha256'] === $translated['filter_sha256']
	&& $filtered['nat_sha256'] !== $translated['nat_sha256'], 'Filter and NAT fingerprints were not independent.');
if ($argv[1] === 'bootstrap') {
	$empty = $runtime->inspect();
	requireRuntime(!$empty['enabled'] && $empty['empty'], 'The router must begin with disabled, empty PF.');
	refusedRuntime(fn () => $load($filter, $empty), DomainException::class);
	refusedRuntime(fn () => $runtime->withPrepared("block drop all\n", static fn() => false), TypeError::class);
	$expired = $runtime->withPrepared($filter, static fn(array $native, callable $activate): callable => $activate);
	refusedRuntime(fn () => $expired($empty, true), LogicException::class, 'closed');
	refusedRuntime(fn () => $expected(candidateRuntime('fsabsent999', $argv[3], false)), DomainException::class, 'LAN device');
	refusedRuntime(fn () => $expected(candidateRuntime($argv[2], 'fsabsent999', true)), DomainException::class, 'WAN IPv4');
	refusedRuntime(fn () => CommandOutput::read([PHP_BINARY, '-r', 'echo str_repeat("x", 128);'], 64),
		RuntimeException::class, 'exceeded its limit');
	pfFixture("pass quick all\n", ['-R', '-N']);
	$foreign = $runtime->inspect();
	refusedRuntime(fn () => $load($filter, $foreign, true), DomainException::class);
	requireRuntime($runtime->inspect() === $foreign, 'Foreign disabled rules changed.');
	pfFixture('', ['-R', '-N']);
	requireRuntime($load($filter, $empty, true) === $filtered, 'Fresh bootstrap failed.');
	pfLab(['-d']);
	$interrupted = $runtime->inspect();
	requireRuntime(!$interrupted['enabled'] && !$interrupted['empty'], 'Expected matching staged, disabled PF.');
	requireRuntime($load($filter, $interrupted, true) === $filtered, 'Interrupted bootstrap did not resume.');
	requireRuntime($load($filter, $filtered) === $filtered, 'An idempotent load failed.');
	echo "Verified explicit bootstrap and resumed matching disabled PF. Foreign, missing-interface and untrusted inputs refused.\n";
	exit;
}

$states = pfLab(['-vv', '-s', 'states']);
requireRuntime(preg_match('/^\s*id:\s+([0-9a-f]+)\s+creatorid:\s+([0-9a-f]+)/m', $states, $state) === 1,
	'Expected a state from the peer echo.');
requireRuntime($load($nat, $filtered) === $translated && $runtime->inspect() === $translated,
	'Native NAT activation readback did not match.');
requireRuntime(str_contains(pfLab(['-vv', '-s', 'states']), trim($state[0])), 'Policy replacement cleared the peer state.');
refusedRuntime(fn () => $load($filter, $filtered), DomainException::class);
requireRuntime($runtime->inspect() === $translated, 'A stale precondition changed NAT.');
echo "Verified separate native filter and NAT fingerprints, existing peer state and stale-load refusal.\n";
printf("Native filter SHA-256 %s\nNative NAT SHA-256 %s\nRetained VNET state %s/%s\n",
	$translated['filter_sha256'], $translated['nat_sha256'], $state[1], $state[2]);

// Force a kernel refusal after successful parse using this disposable VNET's anchor limit.
pfFixture("set limit anchors 1\n", ['-O']);
requireRuntime(preg_match('/^anchors\s+hard limit\s+1$/m', pfLab(['-s', 'memory'])) === 1,
	'The disposable VNET did not accept the one-anchor test limit.');
$tooMany = '';
for ($index = 0; $index < 32; ++$index) {
	$tooMany .= "anchor \"fixture_$index\" {\nblock return all\n}\n";
}
pfFixture($tooMany, ['-n', '-R', '-N']);
pfFixture($tooMany, ['-R', '-N'], false);
requireRuntime(hash('sha256', pfLab(['-s', 'rules'])) === $translated['filter_sha256']
	&& hash('sha256', pfLab(['-s', 'nat'])) === $translated['nat_sha256'], 'Rejected kernel transaction changed native rules.');
echo "A parse-valid transaction exceeded the VNET anchor limit. Both previous native rule streams survived.\n";
pfLab(['-t', 'fs_external_fixture', '-T', 'add', '192.0.2.9']);
refusedRuntime(fn () => $runtime->inspect(), DomainException::class, 'external anchors, tables');
pfLab(['-t', 'fs_external_fixture', '-T', 'kill']);
requireRuntime($runtime->inspect() === $translated, 'Readback no longer matches the accepted policy.');
pfFixture("set skip on {$argv[2]}\n", ['-m', '-O']);
refusedRuntime(fn () => $runtime->inspect(), DomainException::class, 'bypasses filtering');
echo "Refused unmanaged PF tables and an interface marked skip.\n";
