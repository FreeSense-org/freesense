<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Run only via firewall-traffic.sh --pf-tables-lab. The launcher owns the private VNET and fixture directory. */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Aliases\AliasTables;
use FreeSense\Firewall\Activation\FsFilterFingerprint;
use FreeSense\Firewall\Activation\FsFilterRuntime;
use FreeSense\Firewall\Activation\FsFilterSyntax;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\System\CommandOutput;

require dirname(__DIR__, 2) . '/src/usr/local/FreeSense/autoload.php';

function checkTables(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function pfTables(array $args): string {
	$result = CommandOutput::read(['/sbin/pfctl', '-q', ...$args], 65536);
	checkTables($result->exitCode === 0, 'Unexpected pfctl failure inside the alias VNET.');
	return $result->stdout;
}
function loadTables(string $rules): void {
	(new FsFilterSyntax())->staged($rules, static fn(string $file) => pfTables(['-R', '-N', '-T', 'load', '-o', 'none', '-f', $file]));
}
function refuseTables(callable $operation): void {
	try {
		$operation();
	} catch (DomainException) {
		return;
	}
	throw new RuntimeException('An unowned native table change was accepted.');
}

checkTables(PHP_OS === 'FreeBSD' && trim(CommandOutput::read(['/sbin/sysctl', '-n', 'security.jail.jailed'])->stdout) === '1'
	&& $argc === 4 && preg_match('/\Afspt_([A-Za-z0-9]{8})_router\z/', gethostname(), $suffix) === 1
	&& preg_match('/\Aepair[0-9]+a\z/', $argv[2]) && $argv[3] === '/tmp/freesense-pf.' . $suffix[1]
	&& in_array($argv[1], ['bootstrap', 'retire'], true), 'Run this fixture in the opt-in PF table lab.');
[, $phase, $device, $dir] = $argv;
$store = new ConfigurationStore($dir);
$journal = new ActivationJournal($dir);
$pf = new FsFilterRuntime();
$service = new PolicyActivation($store, $journal, $pf);
$base = '<freesense format="2.0"><interfaces><lan><enable/><if>' . $device . '</if></lan></interfaces>';
$catalog = '<aliases><alias><name>ClientHosts</name><member>192.0.2.2</member><member>2001:db8::2</member></alias>'
	. '<alias><name>ServiceHosts</name><member>192.0.2.1</member></alias></aliases>';
$saved = $base . $catalog . '<firewall><rule id="11111111111111111111111111111111" enabled="true" action="pass"'
	. ' source="@ClientHosts" destination="@ServiceHosts"/></firewall></freesense>';
$candidate = static fn(): SavedCandidate => SavedCandidate::fromDocument($store->document());
if ($phase === 'bootstrap') {
	$store->save($saved);
	$policy = $candidate();
	$first = $service->apply(hash('sha256', $policy->text));
	$prior = $pf->inspect();
	checkTables(count($prior['tables']) === 2 && $prior['tables'] === FsFilterFingerprint::tablesFor($policy), 'Alias rows or flags differed.');
	$store->save(str_replace('2001:db8::2', '2001:db8::3', $saved));
	$next = $candidate();
	$second = $service->apply(hash('sha256', $next->text));
	$new = $pf->inspect();
	checkTables($prior['filter_sha256'] === $new['filter_sha256'] && $prior['nat_sha256'] === $new['nat_sha256']
		&& $prior['tables'] !== $new['tables'] && $first !== $second, 'Member-only change was not observable.');
	checkTables($service->rollback($second, $first) === $first && $pf->inspect() === $prior, 'Literal rollback did not restore the prior table.');

	loadTables($next->text);
	checkTables($service->status()['active_sha256'] === null, 'External row replacement was reported as confirmed.');
	refuseTables($service->recover(...));
	loadTables($policy->text);
	echo "Verified mixed-family table flags and rows, member-only activation, exact rollback and external replacement refusal.\n";
	exit;
}

$state = $journal->read();
$before = $state['current']['native'];
$store->save($base . '</freesense>');
$deny = $candidate();
$target = ['sha256' => hash('sha256', $deny->text), 'rules' => $deny->ruleRevision, 'nat' => $deny->natRevision,
	'candidate' => $deny, 'native' => $pf->withPrepared($deny, static fn(array $expected): array => $expected)];
$state['pending'] = ['before' => $before, 'target' => $target, 'operation' => 'apply'];
$journal->write($state);
$states = pfTables(['-s', 'states']);
checkTables(str_contains($states, '192.0.2.2'), 'An established alias-matched state is required.');
// Simulate process death immediately after the real ruleset transaction and after the first exact-name retirement.
loadTables($deny->text);
$left = FsFilterFingerprint::remaining($pf->inspect(), $target['native'], $before['tables']);
checkTables(is_array($left) && count($left) === 2, 'Expected two original tables retained by the old state.');
pfTables(['-t', array_key_first($left), '-T', 'kill']);
$interrupted = $pf->inspect();
checkTables(count($interrupted['tables']) === 1, 'First named retirement did not take effect.');
$foreign = AliasTables::nativeName('UnownedPeers');
pfTables(['-t', $foreign, '-T', 'add', '203.0.113.11']);
refuseTables($service->recover(...));
checkTables(str_contains(pfTables(['-t', $foreign, '-T', 'show']), '203.0.113.11')
	&& array_intersect_key($pf->inspect()['tables'], $interrupted['tables']) === $interrupted['tables'],
	'Refused recovery modified an unowned table or discarded the predecessor.');
pfTables(['-t', $foreign, '-T', 'kill']);
checkTables($service->recover() === $target['sha256'] && $pf->inspect() === $target['native']
	&& str_contains(pfTables(['-s', 'states']), '192.0.2.2'), 'Retirement recovery changed states or left obsolete tables.');
checkTables($service->rollback($target['sha256']) === $state['current']['sha256'] && $pf->inspect() === $before,
	'Rollback did not recreate the retired tables.');
echo "Recovered the real target after one of two retirements, preserved an unrelated table on refusal, retained the peer state and replayed both tables.\n";


// Finally force a parse-valid kernel rejection. Any leftover anchor remains confined to this disposable VNET.
$first = $state['current']['sha256'];
$prior = $before;
$store->save(str_replace('2001:db8::2', '2001:db8::3', $saved));
$next = $candidate();
$second = hash('sha256', $next->text);
$new = $pf->withPrepared($next, static fn(array $expected): array => $expected);
$journalState = $journal->read();
$journalState['pending'] = ['before' => $prior, 'operation' => 'apply', 'target' => [
	'sha256' => $second, 'rules' => $next->ruleRevision, 'nat' => $next->natRevision, 'candidate' => $next, 'native' => $new,
]];
$journal->write($journalState);
(new FsFilterSyntax())->staged("set limit anchors 1\n", static fn(string $file) => pfTables(['-O', '-f', $file]));
$rejected = $next->text;
foreach (range(1, 8) as $i) {
	$rejected .= "anchor \"table_fixture_$i\" {\nblock drop all\n}\n";
}
(new FsFilterSyntax())->staged($rejected, static function (string $file): void {
	pfTables(['-n', '-R', '-N', '-T', 'load', '-o', 'none', '-f', $file]);
	$result = CommandOutput::read(['/sbin/pfctl', '-q', '-R', '-N', '-T', 'load', '-o', 'none', '-f', $file]);
	checkTables($result->exitCode !== 0, 'The VNET did not refuse the anchor-limit transaction.');
});
if (trim(pfTables(['-s', 'Anchors'])) !== '') {
	refuseTables($service->recover(...));
	checkTables($journal->read()['pending'] !== null, 'Unknown anchor residue cleared the interrupted intent.');
	foreach ($prior['tables'] as $name => $table) {
		$rows = array_map(trim(...), explode("\n", trim(pfTables(['-t', $name, '-T', 'show']))));
		checkTables(FsFilterFingerprint::members($rows) === $table['members_sha256'], 'A rejected transaction modified prior table rows.');
	}
	checkTables(hash('sha256', pfTables(['-s', 'rules'])) === $prior['filter_sha256']
		&& hash('sha256', pfTables(['-s', 'nat'])) === $prior['nat_sha256'], 'A rejected transaction changed filter or translation.');
	echo "Recovery refused the unknown anchor left by the real kernel rejection, preserving the pending journal and the prior table contents.\n";
	return;
}
checkTables(FsFilterFingerprint::afterRefusal($pf->inspect(), $prior), 'Unrecognized native predecessor following the VNET refusal.');
echo "The rejected transaction left only the recognized inactive bit on exact predecessor tables.\n";
checkTables($service->recover() === $second && $pf->inspect() === $new && $service->rollback($second) === $first,
	'Could not recover the pending generation after resolving the native refusal.');
