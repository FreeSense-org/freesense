<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Traffic shaper: the 1.2 elements, ALTQ and dummynet text, rule fields, the native load, wizards, editors and the import. */

use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\FsFilterRuntime;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Firewall\Schedules\Schedule;
use FreeSense\Firewall\Schedules\Schedules;
use FreeSense\Firewall\Shaper\AltqCapability;
use FreeSense\Firewall\Shaper\QueueStatistics;
use FreeSense\Firewall\Shaper\ShaperDocument;
use FreeSense\Firewall\Shaper\ShaperPolicy;
use FreeSense\Firewall\Shaper\ShaperRuntime;
use FreeSense\Http\Firewall\LimiterForm;
use FreeSense\Http\Firewall\ShaperForm;
use FreeSense\Http\Firewall\ShaperWizardForm;
use FreeSense\Http\SystemCommand;
use FreeSense\Http\FormError;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/FakePfFacts.php';

function shaperCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

function shaperRefuses(Closure $call, string $part): void {
	try {
		$call();
	} catch (FormError $error) {
		$text = $error->getMessage() . ' ' . json_encode($error->fields ?? []);
		shaperCheck(str_contains($text, $part), "Refused for another reason: $text");
		return;
	} catch (InvalidArgumentException | DomainException $error) {
		shaperCheck(str_contains($error->getMessage(), $part), "Refused for another reason: {$error->getMessage()}");
		return;
	}
	throw new RuntimeException("Not refused: $part");
}

$dir = sys_get_temp_dir() . '/freesense-shaper-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><system><timezone>UTC</timezone></system><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
		. '<wan><enable/><if>em1</if><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet><upstream4>198.51.100.1</upstream4></wan></interfaces></freesense>');
	$allow = static fn(): bool => true;
	$run = static function (SystemCommand $form, array $values) use ($store, $allow): array {
		return $form->execute($store, ['revision' => ShaperDocument::revision($store->document())] + $values, $allow);
	};
	$rules = static fn(): array => (new StoredPolicy($store))->read()['rules'];
	$compile = static fn(?string $when = null): SavedCandidate => SavedCandidate::fromDocument($store->document(),
		now: $when === null ? null : (new DateTimeImmutable($when, new DateTimeZone('UTC')))->getTimestamp());

	// ---- ALTQ through the page commands, in the 1.2 element names ----
	$run(ShaperForm::SaveInterface, ['interface' => 'wan', 'enabled' => true, 'scheduler' => 'HFSC', 'bandwidth' => '100', 'bandwidthtype' => 'Mb']);
	$queue = static fn(string $name, array $more = [], string $parent = '', string $interface = 'wan') => $run(ShaperForm::SaveQueue,
		['interface' => $interface, 'parent' => $parent, 'newname' => $name, 'enabled' => true] + $more);
	$queue('qDefault', ['default' => true, 'ecn' => true, 'bandwidth' => '20', 'bandwidthtype' => '%']);
	$queue('qInternet', ['bandwidth' => '80', 'bandwidthtype' => 'Mb', 'linkshare' => true, 'linkshare3' => '80Mb']);
	$queue('qACK', ['bandwidth' => '10', 'bandwidthtype' => '%', 'realtime' => true, 'realtime1' => '5Mb', 'realtime2' => '10', 'realtime3' => '2Mb',
		'upperlimit' => true, 'upperlimit3' => '50Mb'], 'qInternet');
	$xml = $store->read();
	shaperCheck(preg_match('~<shaper><queue><interface>wan</interface><name>wan</name><enabled>on</enabled>.*<queue><interface>wan</interface><name>qDefault</name>~s', $xml) === 1
		&& str_contains($xml, '<realtime>on</realtime><realtime1>5Mb</realtime1><realtime2>10</realtime2><realtime3>2Mb</realtime3>'), "1.2 shaper elements: $xml");
	shaperRefuses(static fn() => $queue('qOther', ['default' => true]), 'Only one default queue');
	shaperRefuses(static fn() => $queue('qDefault'), 'same name');
	shaperRefuses(static fn() => $queue('qBig', ['bandwidth' => '90', 'bandwidthtype' => 'Mb']), 'higher than parent');
	shaperRefuses(static fn() => $queue('root_x'), 'root_');
	shaperRefuses(static fn() => $queue('qCurve', ['linkshare' => true, 'linkshare1' => '1Mb', 'linkshare3' => '2Mb']), 'missing (d)');
	shaperRefuses(static fn() => $run(ShaperForm::SaveInterface, ['interface' => 'wan', 'scheduler' => 'CODELQ', 'bandwidth' => '100', 'bandwidthtype' => 'Mb']),
		'CODELQ has no child queues');

	$text = $compile()->shaper?->altq() ?? '';
	shaperCheck($text === "altq on em1 hfsc bandwidth 100Mb queue { qDefault, qInternet }\n"
		. "queue qDefault on em1 bandwidth 20% hfsc ( ecn, default )\n"
		. "queue qInternet on em1 bandwidth 80Mb hfsc ( linkshare 80Mb ) { qACK }\n"
		. "queue qACK on em1 bandwidth 10% hfsc ( realtime (5Mb, 10, 2Mb), upperlimit 50Mb )\n", "ALTQ statements:\n$text");

	// PRIQ and CBQ words; a shaper without a default queue is not loaded.
	$run(ShaperForm::SaveInterface, ['interface' => 'lan', 'enabled' => true, 'scheduler' => 'PRIQ', 'bandwidth' => '1', 'bandwidthtype' => 'Gb']);
	$queue('qLan', ['priority' => '2'], '', 'lan');
	shaperCheck(!str_contains((string)$compile()->shaper?->altq(), 'em0'), 'No default queue, no LAN queues.');
	$run(ShaperForm::SaveQueue, ['interface' => 'lan', 'original' => 'qLan', 'newname' => 'qLan', 'enabled' => true, 'priority' => '2', 'default' => true]);
	shaperRefuses(static fn() => $queue('qSame', ['priority' => '2'], '', 'lan'), 'already used');
	shaperRefuses(static fn() => $queue('qSub', ['priority' => '3'], 'qLan', 'lan'), 'cannot have child queues');
	shaperCheck(str_contains((string)$compile()->shaper?->altq(), "altq on em0 priq bandwidth 1Gb queue { qLan }\nqueue qLan on em0 priority 2 priq ( default )\n"), 'PRIQ.');

	// ---- Limiters ----
	$store->editDocument(static fn(DOMDocument $doc): array => Schedules::put($doc, Schedules::draft($doc)['revision'], null,
		Schedule::of('office', '', '', [['position' => '1,2,3,4,5', 'hour' => '8:00-17:00']], edited: true)));
	$limit = static fn(array $values): array => $run(LimiterForm::SaveLimiter, $values + ['enabled' => true]);
	shaperRefuses(static fn() => $limit(['newname' => 'down', 'bandwidth' => [['bw' => '20', 'bwscale' => 'Mb', 'bwsched' => 'always']]]), 'always');
	$store->editDocument(static fn(DOMDocument $doc): array => Schedules::put($doc, Schedules::draft($doc)['revision'], null,
		Schedule::of('always', '', '', [['position' => '1,2,3,4,5,6,7', 'hour' => '0:00-23:59']], edited: true)));
	$limit(['newname' => 'down', 'bandwidth' => [['bw' => '20', 'bwscale' => 'Mb', 'bwsched' => 'office'], ['bw' => '90', 'bwscale' => 'Mb', 'bwsched' => 'always']],
		'mask' => 'dstaddress', 'maskbits' => '24', 'qlimit' => '200', 'delay' => '5', 'aqm' => 'codel', 'ecn' => true, 'sched' => 'fq_codel',
		'param_fq_codel_target' => '7']);
	$limit(['newname' => 'up', 'bandwidth' => [['bw' => '10', 'bwscale' => 'Mb']]]);
	$limit(['parent' => 'up', 'newname' => 'upq', 'weight' => '30', 'mask' => 'srcaddress']);
	shaperRefuses(static fn() => $limit(['newname' => 'upq', 'bandwidth' => [['bw' => '1', 'bwscale' => 'Mb']]]), 'same name');
	shaperRefuses(static fn() => $limit(['newname' => 'two', 'bandwidth' => [['bw' => '1', 'bwscale' => 'Mb'], ['bw' => '2', 'bwscale' => 'Mb']]]), 'schedule');
	shaperRefuses(static fn() => $limit(['newname' => 'none', 'bandwidth' => []]), 'At least one');
	shaperRefuses(static fn() => $store->editDocument(static fn(DOMDocument $doc): array => Schedules::remove($doc, Schedules::draft($doc)['revision'], 'office')),
		'limiter down');
	$limiters = ShaperDocument::limiters($store->document());
	shaperCheck($limiters['down']->number === 1 && $limiters['up']->number === 2 && $limiters['up']->queues[0]->number === 1, 'Pipe and queue numbers.');

	$noon = $compile('2026-11-30 12:00');
	$night = $compile('2026-11-30 21:00');
	$commands = static fn(SavedCandidate $candidate): array => array_map(static fn(array $words): string => implode(' ', $words),
		$candidate->shaper->commands($candidate->schedules?->open ?? []));
	shaperCheck($commands($noon) === [
		'pipe 1 config bw 20Mb queue 200 delay 5 mask dst-ip6 /128 dst-ip 0xffffff00 codel target 5ms interval 100ms ecn',
		'sched 1 config pipe 1 mask dst-ip6 /128 dst-ip 0xffffff00 type fq_codel target 7ms interval 100ms quantum 1514 limit 10240 flows 1024 ecn',
		'pipe 2 config bw 10Mb droptail', 'sched 2 config pipe 2 type wf2q+',
		'queue 1 config pipe 2 weight 30 mask src-ip6 /128 src-ip 0xffffffff droptail',
	], "dnctl at noon:\n" . implode("\n", $commands($noon)));
	shaperCheck(str_starts_with($commands($night)[0], 'pipe 1 config bw 90Mb '), 'The open schedule picks the bandwidth.');
	shaperCheck($noon->text !== $night->text, 'Another bandwidth is another generation.');

	// ---- Rule fields ----
	$policy = new StoredPolicy($store);
	$save = static fn(array $list) => $policy->replace($policy->read()['revision'], $list);
	$save([
		['enabled' => true, 'action' => 'pass', 'source' => '192.0.2.10', 'destination' => 'any', 'defaultqueue' => 'qACK', 'ackqueue' => 'qDefault',
			'dnpipe' => 'down', 'pdnpipe' => 'up'],
		['enabled' => true, 'action' => 'pass', 'source' => '192.0.2.11', 'destination' => 'any', 'dnpipe' => 'upq'],
		['enabled' => true, 'action' => 'match', 'traffic' => 'floating', 'direction' => 'out', 'interfaces' => ['wan'], 'quick' => false,
			'source' => 'any', 'destination' => 'any', 'protocol' => 'udp', 'destination_port' => 5060, 'defaultqueue' => 'qDefault'],
	]);
	$text = $compile()->text;
	shaperCheck(str_contains($text, 'from 192.0.2.10 to any queue (qACK, qDefault) dnpipe (1, 2) tag FS_')
		&& str_contains($text, 'from 192.0.2.11 to any dnqueue (1) ') && str_contains($text, 'port 5060 queue (qDefault)'), "Rule shaping:\n$text");
	$bad = static fn(array $fields) => static fn() => $save([['enabled' => true, 'action' => 'pass', 'source' => 'any', 'destination' => 'any'] + $fields]);
	shaperRefuses($bad(['ackqueue' => 'qACK']), 'queue must be selected');
	shaperRefuses($bad(['defaultqueue' => 'qACK', 'ackqueue' => 'qACK']), 'cannot be the same');
	shaperRefuses($bad(['pdnpipe' => 'up']), 'In direction');
	shaperRefuses($bad(['dnpipe' => 'up', 'pdnpipe' => 'upq']), 'same type');
	shaperRefuses($bad(['defaultqueue' => 'nowhere']), 'does not exist');
	shaperRefuses($bad(['dnpipe' => 'down', 'pdnpipe' => 'up', 'traffic' => 'floating', 'interfaces' => ['wan']]), 'without choosing a direction');
	// A client that does not send the fields keeps them.
	$stripped = array_map(static fn(array $rule): array => array_diff_key($rule, ['dnpipe' => 1, 'pdnpipe' => 1, 'defaultqueue' => 1, 'ackqueue' => 1]), $rules());
	$save($stripped);
	shaperCheck($rules()[0]['dnpipe'] === 'down', 'Omitted shaping was dropped.');

	// The journal restores the same policy, and PF prints neither queue statements nor the limiter digest.
	$candidate = $compile('2026-11-30 12:00');
	$restored = SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $candidate->input());
	shaperCheck($restored->text === $candidate->text && $restored->matchesSavedPolicy($store->document()), 'Journal round trip.');
	shaperCheck(FsFilterRuntime::canonicalLineCount($candidate)
		=== count(preg_grep('/\A(?!#|set |altq |queue )./', explode("\n", $candidate->text))), 'Canonical line count.');

	// ---- Renames and removals follow into the rules ----
	$run(ShaperForm::SaveQueue, ['interface' => 'wan', 'original' => 'qACK', 'newname' => 'qAck2', 'enabled' => true, 'bandwidth' => '10', 'bandwidthtype' => '%']);
	shaperCheck($rules()[0]['defaultqueue'] === 'qAck2', 'Renamed queue.');
	$run(ShaperForm::RemoveQueue, ['interface' => 'wan', 'name' => 'qAck2']);
	shaperCheck(!isset($rules()[0]['defaultqueue']) && !isset($rules()[0]['ackqueue']), 'Removed queue leaves the rule, with its acknowledge queue.');
	$run(LimiterForm::RemoveLimiter, ['name' => 'down']);
	shaperCheck(!isset($rules()[0]['dnpipe']) && $rules()[1]['dnpipe'] === 'upq', 'Removed limiter leaves the rule.');
	$run(ShaperForm::CloneQueue, ['name' => 'qDefault', 'interface' => 'lan']);
	shaperCheck(ShaperDocument::shapers($store->document())['lan']->root->find('qDefault') !== null, 'Cloned queue.');

	// ---- Wizards ----
	$answers = ['type' => 'multi', 'links' => [['interface' => 'wan', 'scheduler' => 'HFSC', 'upload' => '20', 'uploadunit' => 'Mb', 'download' => '100',
		'downloadunit' => 'Mb']], 'locals' => [['interface' => 'lan', 'scheduler' => 'HFSC']], 'voip_enable' => true, 'voip_provider' => 'Asterisk',
		'voip_uploads' => [['bandwidth' => '1', 'unit' => 'Mb']], 'voip_downloads' => [['bandwidth' => '2', 'unit' => 'Mb']],
		'penalty_enable' => true, 'penalty_address' => '192.0.2.99', 'penalty_bandwidth' => '5', 'p2p_enable' => true, 'p2p_catchall' => true,
		'p2p_bandwidth' => '3', 'p2p' => ['bittorrent'], 'games_enable' => true, 'games' => ['steam'], 'others_enable' => true,
		'others_high' => ['dns'], 'others_low' => ['smtp']];
	$result = $run(ShaperWizardForm::Wizard, $answers);
	$wizard = array_values(array_filter($rules(), static fn(array $rule): bool => $rule['wizard'] ?? false));
	shaperCheck($result['interfaces'] === 2 && $result['rules'] === count($wizard) && count($rules()) === count($wizard) + 3, 'Wizard rules are added after the others.');
	$names = ShaperDocument::shapers($store->document())['wan']->root->names();
	shaperCheck($names === ['qInternet', 'qACK', 'qOthersDefault', 'qP2P', 'qVoIP', 'qGames', 'qOthersHigh', 'qOthersLow'], 'WAN queues: ' . implode(' ', $names));
	shaperCheck(ShaperDocument::shapers($store->document())['lan']->root->names()[0] === 'qInternet'
		&& ShaperDocument::shapers($store->document())['lan']->defaultQueue() === 'qP2P', 'With a catch all, peer to peer is the default.');
	$descriptions = array_column($wizard, 'description');
	shaperCheck(in_array('Penalty Box', $descriptions, true) && in_array('m_Other DNS1 outbound', $descriptions, true)
		|| array_any($descriptions, static fn(string $d): bool => str_starts_with($d, 'm_Other')), 'Application rules.');
	$text = $compile()->text;
	shaperCheck(str_contains($text, 'match on em1 inet proto udp from any to any port 5060:5069 queue (qVoIP)'),
		"Wizard match rules:\n$text");
	// A second run replaces the first one's queues and rules.
	$run(ShaperWizardForm::Wizard, ['type' => 'dedicated', 'links' => [['interface' => 'wan', 'scheduler' => 'CBQ', 'upload' => '10', 'uploadunit' => 'Mb',
		'download' => '50', 'downloadunit' => 'Mb', 'local' => 'lan', 'localscheduler' => 'PRIQ']], 'voip_enable' => true, 'voip_provider' => 'Generic',
		'voip_uploads' => [['bandwidth' => '1', 'unit' => 'Mb']]]);
	$again = array_values(array_filter($rules(), static fn(array $rule): bool => $rule['wizard'] ?? false));
	shaperCheck(count($again) === 1 && $again[0]['dscp'] === 'lowdelay' && count($rules()) === 4, 'Replaced wizard rules.');
	shaperCheck(str_contains($compile()->text, 'altq on em1 cbq bandwidth 10Mb'), 'CBQ wizard queues load.');
	shaperRefuses(static fn() => $run(ShaperWizardForm::Wizard, ['links' => [['interface' => 'wan'] + $answers['links'][0]], 'locals' => [['interface' => 'wan',
		'scheduler' => 'HFSC']]] + $answers), 'twice');
	shaperRefuses(static fn() => $run(ShaperWizardForm::Wizard, ['penalty_bandwidth' => '40'] + $answers), '2% and 15%');
	$run(ShaperForm::Reset, []);
	shaperCheck(ShaperDocument::shapers($store->document()) === [] && count($rules()) === 3, 'Remove shaper takes the wizard rules.');

	// ---- Native load order and the portal's pipe range ----
	$facts = new FakePfFacts();
	$ran = [];
	$runtime = new ShaperRuntime($facts, static function (array $argv) use (&$ran): array { $ran[] = implode(' ', $argv); return [0, '']; }, "$dir/limiters.json");
	$shaped = ShaperPolicy::fromDocument($store->document());
	$runtime->prepare($shaped, [], "$dir/rules");
	$runtime->retire($shaped);
	shaperCheck($ran[0] === '/sbin/kldload -n dummynet' && in_array('/sbin/dnctl -q pipe 2 config bw 10Mb droptail', $ran, true)
		&& !array_any($ran, static fn(string $line): bool => str_contains($line, 'pfctl -q -A')), 'Limiters without queues: ' . implode("\n", $ran));
	$ran = [];
	$runtime->prepare(null, [], "$dir/rules");
	$runtime->retire(null);
	shaperCheck($ran === ['/sbin/dnctl -q queue delete 1', '/sbin/dnctl -q pipe delete 2'], 'Only own limiters are removed: ' . implode("\n", $ran));
	$facts->queues = [['interface' => 'em1', 'name' => 'old', 'bandwidth' => 1]];
	$ran = [];
	shaperRefuses(static fn() => (new ShaperRuntime($facts, static fn(array $argv): array => [1, ''], "$dir/limiters.json"))->prepare(null, [], "$dir/rules"), 'queues were refused');

	shaperCheck(AltqCapability::capable('em0', false) && AltqCapability::capable('em0.10', false) && !AltqCapability::capable('vtnet0', false)
		&& AltqCapability::capable('vtnet0', true) && !AltqCapability::capable('wg0', false), 'ALTQ drivers.');

	$rows = QueueStatistics::parse("altq on em1 hfsc bandwidth 100Mb queue {qDefault}\n  [ pkts:          5  bytes:        500  dropped pkts:      1 bytes:     60 ]\n"
		. "  [ qlength:   0/ 50 ]\nqueue  qDefault on em1 bandwidth 20Mb hfsc ( default )\n  [ qlength:   3/ 50  borrows:      7  suspends:      2 ]\n");
	shaperCheck($rows[0]['name'] === '' && $rows[0]['packets'] === 5 && $rows[0]['dropped_packets'] === 1 && $rows[0]['children'] === ['qDefault']
		&& $rows[1]['name'] === 'qDefault' && $rows[1]['length'] === 3 && $rows[1]['borrows'] === 7 && $rows[1]['limit'] === 50, json_encode($rows));

	// ---- 1.2 import ----
	$factory = file_get_contents(__DIR__ . '/fixtures/legacy-1.2/firewall-config.xml');
	if ($factory === false) throw new RuntimeException('No factory fixture.');
	$sections = '<shaper><queue><interface>wan</interface><name>wan</name><scheduler>HFSC</scheduler><bandwidth>10</bandwidth><bandwidthtype>Mb</bandwidthtype>'
		. '<enabled>on</enabled><queue><name>qDefault</name><interface>wan</interface><default>default</default><bandwidth>20</bandwidth>'
		. '<bandwidthtype>%</bandwidthtype><enabled>on</enabled></queue></queue></shaper>'
		. '<dnshaper><queue><name>slow</name><number>3000</number><enabled>on</enabled><bandwidth><item><bw>5</bw><bwscale>Mb</bwscale><bwsched>none</bwsched></item></bandwidth>'
		. '<mask>none</mask><sched>wf2q+</sched><aqm>droptail</aqm></queue></dnshaper>';
	$imported = ConfigurationImporter12::analyse(str_replace('</freesense>', $sections . '</freesense>', str_replace('<filter>',
		'<filter><rule><type>pass</type><interface>lan</interface><protocol>tcp</protocol><source><network>lan</network></source><destination><any/></destination>'
		. '<defaultqueue>qDefault</defaultqueue><dnpipe>slow</dnpipe><descr>shaped</descr></rule>', $factory)));
	shaperCheck($imported['report']['unsupported'] === [], 'Shaper import: ' . implode(' | ', $imported['report']['unsupported']));
	$document = ConfigurationDocument::parse($imported['xml']);
	shaperCheck(ShaperDocument::limiters($document)['slow']->number === 1 && isset(ShaperDocument::shapers($document)['wan']), 'Imported trees; pipe renumbered.');
	$importedRule = array_values(array_filter(StoredPolicy::fromDocument($document)['rules'], static fn(array $rule): bool => ($rule['description'] ?? '') === 'shaped'))[0];
	shaperCheck($importedRule['defaultqueue'] === 'qDefault' && $importedRule['dnpipe'] === 'slow', 'Imported rule shaping.');
} finally {
	array_map(unlink(...), glob("$dir/*") ?: []);
	@rmdir($dir);
}
echo "Traffic shaper, limiter, wizard, native load and import tests passed.\n";
