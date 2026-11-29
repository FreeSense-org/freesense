<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\PfOptions\AdaptiveTimeouts;
use FreeSense\Firewall\ForwardPolicy;
use FreeSense\Firewall\Nat\OneToOnePolicy;
use FreeSense\Firewall\Nat\OneToOneMappings;
use FreeSense\Firewall\PfOptions\NatReflection;
use FreeSense\Firewall\PfOptions\StatePolicy;
use FreeSense\Firewall\PfOptions\Optimization;
use FreeSense\Firewall\PfOptions\PfOptions;
use FreeSense\Firewall\PfOptions\PfOptionsConfig;
use FreeSense\Firewall\PfOptions\ScrubOptions;
use FreeSense\Firewall\PfOptions\StateTimeout;
use FreeSense\Firewall\PfOptions\SynCookies;
use FreeSense\Firewall\PfOptions\VpnScrub;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\PageCatalog;
use FreeSense\Http\Firewall\PfOptionsForm;
use FreeSense\Http\Firewall\PfOptionsPage;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/FakePfFacts.php';
require __DIR__ . '/FakeSystemFacts.php';

function optCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function optField(callable $run, string $field): void {
	try {
		$run();
	} catch (InvalidField $error) {
		optCheck($error->field === $field, "Expected the error on $field, got {$error->field}: {$error->getMessage()}");
		return;
	}
	throw new RuntimeException("Expected a field error on $field.");
}

// 1. The default set renders nothing at all.
$default = new PfOptions();
optCheck($default->render() === '' && $default->renderScrub() === '' && $default->isDefault() && $default->input() === [], 'The default options emit nothing.');
optCheck((new ScrubOptions(false, false, true))->line() === null && (new ScrubOptions(true, false, true))->line() === null, 'Disabled scrub never emits.');
optCheck((new SynCookies())->line() === null && Optimization::Normal->lines() === [], 'Never and normal are the packet filter defaults.');

// 2. Rendering of every option, in the fixed order.
optCheck((new PfOptions(Optimization::Aggressive))->render() === "set optimization aggressive\n", 'Optimization line.');
optCheck((new PfOptions(Optimization::HighLatency))->render() === "set optimization high-latency\n", 'High latency line.');
optCheck(
	(new PfOptions(Optimization::Conservative))
	->render() === "set optimization conservative\nset timeout { udp.first 300, udp.single 150, udp.multiple 900 }\n",
	'Conservative adds the UDP timeouts.');
optCheck((new PfOptions(syncookies: new SynCookies('always')))->render() === "set syncookies always\n", 'Always cookies.');
optCheck((new PfOptions(syncookies: new SynCookies('adaptive')))->render() === "set syncookies adaptive (start 25%, end 12%)\n", 'Adaptive cookie defaults.');
optCheck((new PfOptions(syncookies: new SynCookies('adaptive', 40, 10)))->render() === "set syncookies adaptive (start 40%, end 10%)\n", 'Adaptive cookie values.');
optCheck((new PfOptions(adaptive: new AdaptiveTimeouts(6000, 12000)))->render() === "set timeout { adaptive.start 6000, adaptive.end 12000 }\n", 'Adaptive timeouts.');
optCheck((new PfOptions(maximumStates: 50000))->render() === "set limit states 50000\nset limit src-nodes 50000\n", 'State limit also limits source nodes.');
optCheck((new PfOptions(maximumTableEntries: 400000, maximumFragments: 6000))->render() === "set limit table-entries 400000\nset limit frags 6000\n", 'Table and fragment limits.');
optCheck((new PfOptions(timeouts: ['udpfirst' => 90, 'tcpfirst' => 100, 'tcpfinwait' => 20, 'icmperror' => 5, 'sctpclosed' => 7, 'tcptsdiff' => 3]))->render()
	=== "set timeout { tcp.first 100, tcp.finwait 20, tcp.tsdiff 3, sctp.closed 7, udp.first 90, icmp.error 5 }\n", 'Timeouts render in table order with pf names.');
optCheck((new PfOptions(filterDisabled: true))->render() === "# FreeSense firewall disabled\n", 'The disabled firewall is bound into the reviewed text.');
optCheck((new PfOptions(scrub: new ScrubOptions(true, false)))->renderScrub() === "scrub all no-df fragment reassemble\n"
	&& (new PfOptions(scrub: new ScrubOptions(false, true)))->renderScrub() === "scrub all random-id fragment reassemble\n"
	&& (new PfOptions(scrub: new ScrubOptions(true, true)))->renderScrub() === "scrub all no-df random-id fragment reassemble\n"
	&& (new PfOptions(scrub: new ScrubOptions(true, true, true)))->renderScrub() === '', 'Scrub line and its suppression.');
foreach (StateTimeout::cases() as $timeout) {
	optCheck(preg_match('/\A(tcp|sctp|udp|icmp|other)\.[a-z]+\z/', $timeout->native()) === 1 && $timeout->packetFilterDefault() > 0
		&& $timeout->element() === $timeout->value . 'timeout', $timeout->value . ' maps to a native name.');
}
optCheck(count(StateTimeout::cases()) === 20, 'Twenty state timeouts.');
optCheck(PfOptions::defaultMaximumStates(2048 * 1048576) === 204000 && PfOptions::defaultMaximumStates(0) === 25600
	&& PfOptions::defaultMaximumStates(1048576 * 5) === 1000, 'Memory based default states.');

// 3. Validation names the field.
optField(static fn() => new PfOptions(maximumStates: 0), 'maximumstates');
optField(static fn() => new PfOptions(maximumTableEntries: PfOptions::MAX_LIMIT + 1), 'maximumtableentries');
optField(static fn() => new PfOptions(maximumFragments: -1), 'maximumfrags');
optField(static fn() => new PfOptions(timeouts: ['tcpfirst' => 0]), 'tcpfirsttimeout');
optField(static fn() => new PfOptions(timeouts: ['bogus' => 5]), 'timeouts');
optField(static fn() => new AdaptiveTimeouts(10, 5), 'adaptiveend');
optField(static fn() => new AdaptiveTimeouts(-1, 5), 'adaptivestart');
optField(static fn() => new SynCookies('sometimes'), 'syncookies');
optField(static fn() => new SynCookies('adaptive', 10, 20), 'syncookies_start');
optField(static fn() => new SynCookies('adaptive', 101, 20), 'syncookies_start');
optField(static fn() => new SynCookies('always', 30), 'syncookies_start');
optCheck((new AdaptiveTimeouts(0, 0))->line() === 'set timeout { adaptive.start 0, adaptive.end 0 }', 'Zero values turn adaptive timeouts off.');

// 4. The journal form restores exactly and refuses anything unknown.
$full = new PfOptions(Optimization::Aggressive, new ScrubOptions(true, true, false), new SynCookies('adaptive', 30, 10), new AdaptiveTimeouts(1000, 2000),
	5000, 300000, 4000, ['tcpfirst' => 99, 'udpmultiple' => 70], true);
optCheck(PfOptions::fromInput($full->input())->input() === $full->input() && PfOptions::fromInput($full->input())->render() === $full->render(), 'The journal form round trips.');
foreach ([[], 'text', ['unknown' => 1], ['optimization' => 'fast'], ['scrub_nodf' => false], ['max_states' => '5'], ['timeouts' => []], ['timeouts' => ['tcpfirst' => 0]],
	['adaptive_start' => 5], ['syncookies' => 'adaptive', 'syncookies_start' => 5, 'syncookies_end' => 9]] as $bad) {
	try {
		PfOptions::fromInput($bad);
		throw new RuntimeException('Accepted bad journal input.');
	} catch (InvalidArgumentException) {
	}
}

// 5. The saved configuration: tolerant reading, validated saving, byte-identical default text.
$base = '<freesense format="2.0"><system><hostname>edge</hostname><domain>lab.test</domain><timezone>Europe/Berlin</timezone></system>'
	. '<interfaces><lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces><filter><rule><descr>keep</descr></rule></filter></freesense>';
$doc = ConfigurationDocument::parse($base);
$draft = PfOptionsConfig::draft($doc);
optCheck(PfOptionsConfig::options($doc)->isDefault() && $draft['optimization'] === 'normal' && $draft['syncookies'] === 'never' && $draft['maximumstates'] === ''
	&& $draft['aliasesresolveinterval'] === '' && $draft['checkaliasesurlcert'] === true && $draft['disablefilter'] === false,
		'A configuration without the elements has the defaults.');
optCheck(array_keys(PfOptionsConfig::fields()) === array_keys(['revision' => 0] + array_diff_key($draft, ['revision' => 0]))
	|| count(PfOptionsConfig::fields()) === count($draft), 'The form fields cover the draft.');
$submit = static fn(array $changes, ?array $from = null): array => $changes + ($from ?? $draft);

// A 1.2 style configuration with ignored garbage and an empty element reads as defaults for those values.
$legacy = ConfigurationDocument::parse('<freesense format="2.0"><system><maximumstates></maximumstates><maximumfrags>abc</maximumfrags><tcpfirsttimeout>0</tcpfirsttimeout>'
	. '<optimization>bogus</optimization><syncookies>adaptive</syncookies><syncookies_start>5</syncookies_start><syncookies_end>9</syncookies_end>'
	. '<adaptivestart>10</adaptivestart><scrubnodf>enabled</scrubnodf><disablescrub>yes</disablescrub><udpsingletimeout>45</udpsingletimeout></system></freesense>');
$read = PfOptionsConfig::options($legacy);
optCheck($read->maximumStates === null && $read->maximumFragments === null && $read->optimization === Optimization::Normal && $read->adaptive === null
	&& $read->syncookies->start === null && $read->syncookies->mode === 'adaptive' && $read->timeouts === ['udpsingle' => 45]
		&& $read->scrub->noDontFragment && $read->scrub->disabled, 'Malformed stored values are ignored.');
$before = $legacy->saveXML();
$same = PfOptionsConfig::save($legacy, $submit([], PfOptionsConfig::draft($legacy)));
optCheck($legacy->saveXML() === $before && $same['revision'] === PfOptionsConfig::draft($legacy)['revision'], 'Saving unchanged values writes nothing.');

// A change writes only the changed elements; a second identical save is byte-identical; unrelated sections stay.
$result = PfOptionsConfig::save($doc, $submit(['optimization' => 'aggressive', 'maximumstates' => '50000', 'tcpfirsttimeout' => '100', 'scrubrnid' => true,
	'syncookies' => 'adaptive', 'syncookies_start' => '40', 'syncookies_end' => '10', 'adaptivestart' => '1000', 'adaptiveend' => '2000', 'aliasesresolveinterval' => '600',
	'checkaliasesurlcert' => false]));
optCheck($result['optimization'] === 'aggressive' && $result['maximumstates'] === '50000' && $result['tcpfirsttimeout'] === '100' && $result['scrubrnid'] === true
	&& $result['syncookies_start'] === '40' && $result['aliasesresolveinterval'] === '600' && $result['checkaliasesurlcert'] === false, 'The saved values are returned.');
$xml = $doc->saveXML();
foreach (['<optimization>aggressive</optimization>', '<maximumstates>50000</maximumstates>', '<tcpfirsttimeout>100</tcpfirsttimeout>', '<scrubrnid>enabled</scrubrnid>',
	'<syncookies>adaptive</syncookies>', '<aliasesresolveinterval>600</aliasesresolveinterval>', '<allowinsecurealiasesurl>1</allowinsecurealiasesurl>',
	'<hostname>edge</hostname><domain>lab.test</domain><timezone>Europe/Berlin</timezone>', '<filter><rule><descr>keep</descr></rule></filter>'] as $needle) {
	optCheck(str_contains($xml, $needle), "Missing $needle.");
}
$stable = $doc->saveXML();
PfOptionsConfig::save($doc, $submit([], PfOptionsConfig::draft($doc)));
optCheck($doc->saveXML() === $stable, 'Saving again is byte-identical.');
// Resetting every value to the default removes the elements again (the compiled text is the default text).
$reset = PfOptionsConfig::save($doc, $submit(['optimization' => 'normal', 'maximumstates' => '', 'tcpfirsttimeout' => '', 'scrubrnid' => false, 'syncookies' => 'never',
	'syncookies_start' => '', 'syncookies_end' => '', 'adaptivestart' => '', 'adaptiveend' => '', 'aliasesresolveinterval' => '',
		'checkaliasesurlcert' => true], PfOptionsConfig::draft($doc)));
optCheck(PfOptionsConfig::options($doc)->isDefault() && $reset['checkaliasesurlcert'] === true && !str_contains($doc->saveXML(), 'optimization')
	&& !str_contains($doc->saveXML(), 'aliasesresolveinterval') && !str_contains($doc->saveXML(), 'insecure'), 'Defaults remove the elements.');

// Validation happens before anything is written; a stale revision is refused.
$doc = ConfigurationDocument::parse($base);
$draft = PfOptionsConfig::draft($doc);
$pristine = $doc->saveXML();
foreach ([['maximumstates', ['maximumstates' => '0']], ['maximumfrags', ['maximumfrags' => '99999999999']], ['tcpclosedtimeout', ['tcpclosedtimeout' => '0']],
	['adaptiveend', ['adaptivestart' => '5']], ['adaptiveend', ['adaptivestart' => '9', 'adaptiveend' => '3']],
		['syncookies_start', ['syncookies' => 'adaptive', 'syncookies_start' => '5', 'syncookies_end' => '9']],
	['optimization', ['optimization' => 'fast']], ['aliasesresolveinterval', ['aliasesresolveinterval' => '86401']],
		['aliasesresolveinterval', ['aliasesresolveinterval' => '0']]] as [$field, $change]) {
	optField(static fn() => PfOptionsConfig::save($doc, $change + $draft), $field);
	optCheck($doc->saveXML() === $pristine, "A rejected $field writes nothing.");
}
try {
	PfOptionsConfig::save($doc, ['revision' => str_repeat('0', 64)] + $draft);
	throw new RuntimeException('Accepted a stale revision.');
} catch (DomainException) {
	optCheck($doc->saveXML() === $pristine, 'A stale revision writes nothing.');
}
// Syncookie percentages outside the adaptive mode are not stored (as on the pinned system).
PfOptionsConfig::save($doc, ['syncookies' => 'always', 'syncookies_start' => '30', 'syncookies_end' => '10'] + $draft);
optCheck(str_contains($doc->saveXML(), '<syncookies>always</syncookies>') && !str_contains($doc->saveXML(), 'syncookies_start'), 'Always stores no percentages.');

// 6. Disabling the firewall is guarded: it needs the confirmation and a confirmed management permit.
$doc = ConfigurationDocument::parse($base);
$draft = PfOptionsConfig::draft($doc);
optField(static fn() => PfOptionsConfig::save($doc, ['disablefilter' => true] + $draft), 'confirm_disablefilter');
optField(static fn() => PfOptionsConfig::save($doc, ['disablefilter' => true, 'confirm_disablefilter' => true] + $draft), 'disablefilter');
optCheck($doc->saveXML() === $pristine && !PfOptionsConfig::options($doc)->filterDisabled, 'The refused disable wrote nothing.');
$managed =
	ConfigurationDocument::parse(
	'<freesense format="2.0"><system><hostname>edge</hostname><domain>lab.test</domain><webgui><protocol>https</protocol><port>443</port></webgui></system>'
	. '<interfaces><lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>'
	. '<lan_management><device>em1</device><address>192.0.2.1</address><prefix>24</prefix><client>192.0.2.30</client><port>8443</port><keyId>0123456789ab</keyId>'
	. '<fingerprint>' . str_repeat('ab', 32) . '</fingerprint><expires>4102444800</expires></lan_management></freesense>');
$managedDraft = PfOptionsConfig::draft($managed);
$permit = null;
try {
	$permit = \FreeSense\Firewall\Automatic\ManagementPermit::fromDocument($managed);
} catch (Throwable) {
}
optCheck($permit !== null, 'The fixture has a confirmed management permit.');
{
	$on = PfOptionsConfig::save($managed, ['disablefilter' => true, 'confirm_disablefilter' => true] + $managedDraft);
	optCheck($on['disablefilter'] === true && PfOptionsConfig::options($managed)->filterDisabled
		&& str_contains($managed->saveXML(), '<disablefilter>enabled</disablefilter>'), 'A confirmed disable with a management permit is stored.');
	// Leaving the disabled state needs no confirmation.
	$off = PfOptionsConfig::save($managed, ['disablefilter' => false] + PfOptionsConfig::draft($managed));
	optCheck($off['disablefilter'] === false && !str_contains($managed->saveXML(), 'disablefilter'), 'The firewall can be switched back on without a confirmation.');
}

// 7. The compiler: default text is untouched, options come first, scrub sits before translation, the journal carries them.
$manifest = json_decode((string)file_get_contents(__DIR__ . '/fixtures/pf-golden/manifest.json'), true, 512, JSON_THROW_ON_ERROR);
$inputs = array_values(array_filter($manifest['variants'], static fn(array $variant): bool => $variant['configuration_xml'] === null));
optCheck($inputs !== [], 'The golden corpus has input variants.');
foreach ($manifest['variants'] as $variant) {
	if ($variant['configuration_xml'] !== null) {
		continue;
	}
	$expected = (string)file_get_contents(__DIR__ . '/fixtures/pf-golden/' . $variant['file']);
	$candidate = SavedCandidate::fromInput(str_repeat('a', 64), str_repeat('b', 64), $variant['input']);
	optCheck($candidate->text === $expected && !array_key_exists('pf_options', $candidate->input()) && $candidate->pfOptions->isDefault(),
		$variant['file'] . ' is byte-identical with default options.');
	$tuned = $variant['input'] + ['pf_options' => $full->input()];
	$changed = SavedCandidate::fromInput(str_repeat('a', 64), str_repeat('b', 64), $tuned);
	optCheck(str_starts_with($changed->text, $full->render()) && str_ends_with($changed->text, $expected) === false
		|| str_contains($changed->text, $expected), 'Options precede the unchanged policy text.');
	optCheck(str_contains($changed->text, $full->renderScrub()) && $changed->input()['pf_options'] === $full->input(), 'Scrub is emitted and the journal carries the options.');
	optCheck(strpos($changed->text, 'scrub all') < strpos($changed->text, 'block drop')
		&& strpos($changed->text, 'set limit states') < strpos($changed->text, 'scrub all'),
		'Options, scrub and filter keep the packet filter order.');
	try {
		SavedCandidate::fromInput(str_repeat('a', 64), str_repeat('b', 64), $variant['input'] + ['pf_options' => ['unknown' => true]]);
		throw new RuntimeException('Accepted unknown saved options.');
	} catch (InvalidArgumentException) {
	}
}
$compiled = SavedCandidate::fromDocument(ConfigurationDocument::parse($base));
$tunedDoc = ConfigurationDocument::parse($base);
PfOptionsConfig::save($tunedDoc, ['optimization' => 'high-latency'] + PfOptionsConfig::draft($tunedDoc));
$tuned = SavedCandidate::fromDocument($tunedDoc);
optCheck($tuned->text === "set optimization high-latency\n" . $compiled->text && $tuned->input()['pf_options'] === ['optimization' => 'high-latency'],
	'The saved options reach the compiled policy text.');
PfOptionsConfig::save($tunedDoc, ['optimization' => 'normal'] + PfOptionsConfig::draft($tunedDoc));
optCheck(SavedCandidate::fromDocument($tunedDoc)->text === $compiled->text, 'Resetting the options restores the exact default text.');

// 8. The command and the page: descriptor, grants, read and save through the store.
$schema = PfOptionsForm::Save->schema();
optCheck($schema['path'] === '/api/v1/system/advanced/firewall' && $schema['method'] === 'PUT' && array_keys($schema['fields'])[0] === 'revision'
	&& PfOptionsForm::Save->permission() === ApiPermission::EditAdvancedFirewall, 'Descriptor path, method and grant.');
foreach ($schema['fields'] as $name => $spec) {
	optCheck(is_bool($spec['required']), "$name declares required");
	if ($spec['type'] === 'string') {
		optCheck(($name === 'maxmss' ? $spec['format'] === 'mssOrEmpty' && $spec['maxBytes'] === 5 : $spec['format'] === 'digitsOrEmpty'
			&& $spec['maxBytes'] === 10), "$name is a bounded numeric field");
	}
}
optCheck(array_keys($schema['fields']) === array_keys(PfOptionsConfig::fields()), 'The descriptor lists every saved field.');
$page = PageCatalog::standard()->match('/system/advanced/firewall');
optCheck($page !== null && $page->page->reader === PfOptionsPage::class && $page->page->module === '/assets/system/firewall-options.js'
	&& $page->page->readGrant === ApiPermission::AdvancedFirewall
		&& (ManagementRouter::systemCommands()['saveFirewallOptions'] ?? null) === PfOptionsForm::Save, 'The page is registered once.');
$body = static fn(array $values): array => FormInput::read(['CONTENT_TYPE' => 'application/json'], $schema, json_encode($values, JSON_THROW_ON_ERROR));
try {
	$body(['maximumstates' => '12x'] + $draft);
	throw new RuntimeException('Accepted a non-numeric limit.');
} catch (FormError $error) {
	optCheck(array_key_exists('maximumstates', $error->fields), 'The shared validator names the field.');
}
$directory = sys_get_temp_dir() . '/fs-pf-options-' . bin2hex(random_bytes(6));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$store->initialize();
	$store->save(str_replace('<freesense format="2.0">', '<freesense format="2.0">', $base));
	$facts = new FakePfFacts();
	$facts->timeouts = [['name' => 'tcp.first', 'value' => 120, 'unit' => 'seconds', 'text' => '120s'],
		['name' => 'adaptive.start', 'value' => 60000, 'unit' => 'states', 'text' => '60000 states']];
	$facts->limits = [['name' => 'table-entries', 'limit' => 200000], ['name' => 'frags', 'limit' => 5000], ['name' => 'states', 'limit' => 100000]];
	$system = new FakeSystemFacts();
	$read = (new PfOptionsPage($facts, $system))->read($store, $store->document(), PfOptionsForm::PATH)->packet();
	$data = $read['body']['data'];
	optCheck($read['status'] === 200 && $data['optimization'] === 'normal' && $data['defaults']['tcpfirsttimeout'] === '120' && $data['defaults']['maximumtableentries'] === '200000'
		&& $data['defaults']['udpfirsttimeout'] === '60' && ctype_digit($data['defaults']['maximumstates']), 'The page read carries the defaults.');
	$facts->fail = true;
	$fallback = (new PfOptionsPage($facts, $system))->read($store, $store->document(), PfOptionsForm::PATH)->packet()['body']['data']['defaults'];
	optCheck($fallback['tcpestablishedtimeout'] === '86400' && $fallback['maximumfrags'] === '5000', 'The documented defaults fill in when the kernel cannot answer.');
	$allow = static function (DOMDocument $document): void {
	};
	$result = PfOptionsForm::Save->execute($store, $body(['optimization' => 'conservative', 'revision' => $data['revision']] + $draft), $allow);
	optCheck($result['optimization'] === 'conservative' && str_contains((string)file_get_contents($directory . '/config.xml'),
		'<optimization>conservative</optimization>'), 'The save reaches the store.');
	try {
		PfOptionsForm::Save->execute($store, $body(['optimization' => 'normal', 'revision' => $data['revision']] + $draft), $allow);
		throw new RuntimeException('Accepted a stale revision.');
	} catch (FormError $error) {
		optCheck($error->status === 409, 'A stale revision is a 409.');
	}
	try {
		PfOptionsForm::Save->execute($store, $body(['revision' => $result['revision'], 'tcpfirsttimeout' => '0'] + $draft), $allow);
		throw new RuntimeException('Accepted a zero timeout.');
	} catch (FormError $error) {
		optCheck($error->status === 422 && array_key_exists('tcpfirsttimeout', $error->fields), 'A domain error is a 422 naming the field.');
	}
} finally {
	foreach (glob($directory . '/{,.}*', GLOB_BRACE) ?: [] as $entry) {
		if (is_file($entry)) {
			unlink($entry);
		}
	}
	@rmdir($directory);
}
// 9. State policy, reply-to, NAT reflection, Maximum MSS.
optCheck(StatePolicy::fromStored('') === StatePolicy::IfBound && StatePolicy::fromStored('bogus') === StatePolicy::IfBound
	&& StatePolicy::fromStored('floating') === StatePolicy::Floating, 'The state policy falls back to interface bound.');
$sample =
	"pass in quick on em1 inet from any to any tag X keep state (if-bound)\npass out on em0 reply-to (em0 198.51.100.1) inet from any to any keep state (if-bound) label \"x\"\n";
optCheck((new PfOptions())->filterText($sample) === $sample, 'Default options leave the filter text alone.');
optCheck(str_contains((new PfOptions(statePolicy: StatePolicy::Floating))->filterText($sample), 'keep state (floating)')
	&& !str_contains((new PfOptions(statePolicy: StatePolicy::Floating))->filterText($sample), 'if-bound'),
	'Floating states replace the interface bound clause.');
$noReply = (new PfOptions(replyToDisabled: true))->filterText($sample);
optCheck(!str_contains($noReply, 'reply-to') && str_contains($noReply, 'pass out on em0 inet from any'), 'Disabling reply-to removes the clause only.');
$reflective = new PfOptions(reflection: new NatReflection(true, true, true), statePolicy: StatePolicy::Floating, replyToDisabled: true);
optCheck(PfOptions::fromInput($reflective->input())->input() === $reflective->input()
	&& $reflective->input()['nat_reflection'] === ['port_forwards' => true, 'one_to_one' => true, 'helper' => true]
	&& $reflective->render() === '', 'The journal carries state policy, reflection and reply-to; they add no set lines.');
foreach ([['nat_reflection' => []], ['nat_reflection' => ['port_forwards' => false]], ['nat_reflection' => ['x' => true]],
	['state_policy' => 'if-bound'], ['state_policy' => 'sticky'], ['reply_to_disabled' => false]] as $bad) {
	try {
		PfOptions::fromInput($bad);
		throw new RuntimeException('Accepted bad journal input.');
	} catch (InvalidArgumentException) {
	}
}
$forwardInput = ['lan_device' => 'em1', 'lan_cidr' => '192.0.2.1/24', 'wan_device' => 'em0', 'wan_cidr' => '198.51.100.2/24',
	'entries' => [['id' => str_repeat('a', 32), 'enabled' => true, 'protocol' => 'tcp', 'public_port' => 443, 'target' => '192.0.2.50', 'target_port' => 8443]]];
$forwardPolicy = ForwardPolicy::fromInput($forwardInput);
$pureOnly = new NatReflection(true, false, false);
optCheck($forwardPolicy->reflect(new NatReflection()) === '' && $forwardPolicy->reflect(new NatReflection(false, true, true)) === '',
	'Reflection is empty unless enabled for port forwards.');
optCheck($forwardPolicy->reflect($pureOnly) === "rdr on em1 inet proto tcp from any to 198.51.100.2 port 443 -> 192.0.2.50 port 8443\n",
	'Pure NAT reflection redirects LAN packets.');
optCheck($forwardPolicy->reflect(new NatReflection(true, false, true)) === "rdr on em1 inet proto tcp from any to 198.51.100.2 port 443 -> 192.0.2.50 port 8443\n"
	. "no nat on em1 inet from (em1) to 192.0.2.0/24\nnat on em1 inet proto tcp from 192.0.2.0/24 to 192.0.2.50 port 8443 -> (em1)\n", 'The helper adds the outbound translation.');
$mappings = OneToOneMappings::normalize([['id' => str_repeat('b', 32), 'enabled' => true, 'external' => '198.51.100.60', 'internal' => '192.0.2.60', 'destination' => 'any']]);
$oneToOne = OneToOnePolicy::fromInput(['lan_device' => 'em1', 'lan_cidr' => '192.0.2.1/24', 'wan_device' => 'em0', 'wan_cidr' => '198.51.100.2/24', 'reflect' => [['em1', '192.0.2.0/24', false]], 'entries' => $mappings]);
optCheck($oneToOne->reflect($pureOnly) === '' && $oneToOne->reflect(new NatReflection(false, true, false)) === "rdr on em1 inet from any to 198.51.100.60 -> 192.0.2.60 bitmask\n"
	&& str_ends_with($oneToOne->reflect(new NatReflection(false, true, true)), "nat on em1 inet from 192.0.2.0/24 to 192.0.2.60 -> (em1)\n"), 'Reflection for 1:1 NAT.');
// Compiled into the policy: reflection follows the redirects, filter text is rewritten, default text is unchanged.
$policyInput = ['lan' => 'em1', 'rules' => [], 'nat' => null, 'forwards' => $forwardPolicy->input];
$plain = SavedCandidate::fromInput(str_repeat('a', 64), str_repeat('b', 64), $policyInput);
$reflected = SavedCandidate::fromInput(str_repeat('a', 64), str_repeat('b', 64),
	$policyInput + ['pf_options' => ['nat_reflection' => ['port_forwards' => true, 'helper' => true], 'state_policy' => 'floating']]);
optCheck(str_contains($plain->text, 'rdr on em0 ') && !str_contains($plain->text, 'rdr on em1 '), 'Without options there is no reflection.');
optCheck(str_contains($reflected->text, "rdr on em1 inet proto tcp from any to 198.51.100.2 port 443 -> 192.0.2.50 port 8443\nno nat on em1")
	&& strpos($reflected->text, 'rdr on em0 ') < strpos($reflected->text, 'rdr on em1 ')
		&& strpos($reflected->text, 'nat on em1') < strpos($reflected->text, 'pass in quick on em0'),
		'The reflection reaches the compiled text in packet filter order.');
// The saved configuration: the pinned elements and their effect.
$reflectDoc = ConfigurationDocument::parse($base);
$d = PfOptionsConfig::draft($reflectDoc);
optCheck($d['natreflection'] === 'disable' && $d['statepolicy'] === 'if-bound' && $d['maxmss'] === '' && $d['maxmss_enable'] === false, 'Defaults of the new fields.');
PfOptionsConfig::save($reflectDoc, ['natreflection' => 'purenat', 'enablebinatreflection' => true, 'enablenatreflectionhelper' => true,
	'statepolicy' => 'floating', 'disablereplyto' => true,
	'maxmss_enable' => true, 'maxmss' => '1300'] + $d);
$xml = $reflectDoc->saveXML();
foreach (['<enablenatreflectionpurenat>yes</enablenatreflectionpurenat>', '<enablebinatreflection>yes</enablebinatreflection>',
	'<enablenatreflectionhelper>yes</enablenatreflectionhelper>',
	'<statepolicy>floating</statepolicy>', '<disablereplyto>yes</disablereplyto>', '<maxmss_enable>yes</maxmss_enable>', '<maxmss>1300</maxmss>'] as $needle) {
	optCheck(str_contains($xml, $needle), "Missing $needle.");
}
$opts = PfOptionsConfig::options($reflectDoc);
optCheck($opts->reflection->portForwards && $opts->reflection->oneToOne && $opts->reflection->helper && $opts->statePolicy === StatePolicy::Floating
	&& $opts->replyToDisabled && !str_contains($xml, 'disablenatreflection'), 'The saved options are read back.');
$stableXml = $reflectDoc->saveXML();
PfOptionsConfig::save($reflectDoc, PfOptionsConfig::draft($reflectDoc));
optCheck($reflectDoc->saveXML() === $stableXml, 'Saving the new options again is byte-identical.');
PfOptionsConfig::save($reflectDoc, ['natreflection' => 'disable'] + PfOptionsConfig::draft($reflectDoc));
optCheck(str_contains($reflectDoc->saveXML(), '<disablenatreflection>yes</disablenatreflection>') && !str_contains($reflectDoc->saveXML(), 'purenat')
	&& !PfOptionsConfig::options($reflectDoc)->reflection->portForwards, 'Disabled reflection is stored as disablenatreflection.');
PfOptionsConfig::save($reflectDoc, ['maxmss_enable' => false, 'statepolicy' => 'if-bound'] + PfOptionsConfig::draft($reflectDoc));
optCheck(!str_contains($reflectDoc->saveXML(), 'maxmss') && !str_contains($reflectDoc->saveXML(), 'statepolicy'), 'Disabling the MSS clamp removes both elements.');
// Without any element reflection stays off (2.0 default), and an unrelated save does not add one.
$proxy = ConfigurationDocument::parse('<freesense format="2.0"><system><enablebinatreflection>yes</enablebinatreflection></system></freesense>');
optCheck(PfOptionsConfig::draft($proxy)['natreflection'] === 'disable' && !PfOptionsConfig::options($proxy)->reflection->portForwards, 'Absent elements read as disabled.');
$proxyBefore = $proxy->saveXML();
PfOptionsConfig::save($proxy, ['maximumstates' => '9000'] + PfOptionsConfig::draft($proxy));
optCheck(!str_contains($proxy->saveXML(), 'disablenatreflection') && !str_contains($proxy->saveXML(), 'purenat')
	&& str_contains($proxy->saveXML(), '<maximumstates>9000</maximumstates>') && $proxyBefore !== $proxy->saveXML(),
	'An unrelated save leaves the reflection elements alone.');
optField(static fn() => PfOptionsConfig::save($reflectDoc, ['natreflection' => 'both'] + PfOptionsConfig::draft($reflectDoc)), 'natreflection');
PfOptionsConfig::save($reflectDoc, ['natreflection' => 'proxy', 'reflectiontimeout' => '30'] + PfOptionsConfig::draft($reflectDoc));
$chosen = PfOptionsConfig::options($reflectDoc)->reflection;
optCheck($chosen->mode() === 'proxy' && $chosen->timeout === 30 && str_contains($reflectDoc->saveXML(), '<enablenatreflectionproxy>yes</enablenatreflectionproxy>')
	&& !str_contains($reflectDoc->saveXML(), 'disablenatreflection'), 'NAT + Proxy and its timeout are saved.');
// NAT + Proxy: a loopback relay per port, a redirect to it and its permit.
$mode = new NatReflection(proxy: true, timeout: 30);
optCheck($forwardPolicy->reflect($mode) === "rdr on em1 inet proto tcp from any to 198.51.100.2 port 443 tag FS_PFREFLECT -> 127.0.0.1 port 19000\n"
	&& $forwardPolicy->reflectionPasses($mode) === "pass in quick on em1 inet proto tcp from any to 127.0.0.1 port 19000 tagged FS_PFREFLECT keep state\n"
	&& $forwardPolicy->reflectionPasses($pureOnly) === '', 'NAT + Proxy redirects to the loopback relay and permits it.');
$listeners = $forwardPolicy->proxyListeners($mode);
optCheck(count($listeners) === 1 && str_contains(FreeSense\Firewall\Nat\ReflectionProxy::configuration($listeners, 30),
	"server = /usr/bin/nc\n\tserver_args = -w 30 192.0.2.50 8443\n"), 'The relay connects to the target.');
PfOptionsConfig::save($reflectDoc, ['natreflection' => 'disable', 'reflectiontimeout' => ''] + PfOptionsConfig::draft($reflectDoc));
optField(static fn() => PfOptionsConfig::save($reflectDoc, ['statepolicy' => 'sticky'] + PfOptionsConfig::draft($reflectDoc)), 'statepolicy');
foreach (['575', '65536', '12x', '0'] as $badMss) {
	optField(static fn() => PfOptionsConfig::save($reflectDoc, ['maxmss_enable' => true, 'maxmss' => $badMss] + PfOptionsConfig::draft($reflectDoc)), 'maxmss');
}
optCheck(FreeSense\Validation\TextFormat::MssOrEmpty->accepts('') && FreeSense\Validation\TextFormat::MssOrEmpty->accepts('576')
	&& FreeSense\Validation\TextFormat::MssOrEmpty->accepts('65535')
	&& !FreeSense\Validation\TextFormat::MssOrEmpty->accepts('65536') && !FreeSense\Validation\TextFormat::MssOrEmpty->accepts('0575'), 'The MSS format.');

// 10. The pfsync host identifier and VPN packet processing, scoped to the assigned tunnel interfaces.
$hostOnly = new PfOptions(hostId: '1a2b');
optCheck($hostOnly->render() === "set hostid 0x1a2b\n" && $hostOnly->input() === ['host_id' => '1a2b']
	&& PfOptions::fromInput($hostOnly->input())->render() === $hostOnly->render(), 'The host identifier line and its journal form.');
optField(static fn() => new PfOptions(hostId: '0'), 'pfhostid');
optField(static fn() => new PfOptions(hostId: 'ABC'), 'pfhostid');
optField(static fn() => new PfOptions(hostId: '123456789'), 'pfhostid');
$vpn = new VpnScrub(['tun_wg0', 'ovpns1'], 1400, true, false);
optCheck(
	$vpn
	->lines() === "scrub on tun_wg0 all max-mss 1400 no-df fragment no reassemble\nscrub on ovpns1 all max-mss 1400 no-df fragment no reassemble\n",
	'One VPN scrub rule per tunnel, options in the pinned order.');
optCheck((new VpnScrub(['tun_wg0'], null, false, true))->lines() === "scrub on tun_wg0 all fragment reassemble\n", 'Reassembly alone.');
optCheck(VpnScrub::forDevices([], 1400, true, true) === null && VpnScrub::forDevices(['tun_wg0'], null, false, false) === null, 'No tunnel or no option: no rule at all.');
$scrubOff = new PfOptions(scrub: new ScrubOptions(true, false, true), vpnScrub: new VpnScrub(['tun_wg0'], null, false, true));
optCheck($scrubOff->renderScrub() === "scrub on tun_wg0 all fragment reassemble\n", 'Disable Firewall Scrub leaves the VPN rules, as on the pinned system.');
$ordered = new PfOptions(scrub: new ScrubOptions(true, false, false), vpnScrub: $vpn, hostId: 'c0ffee');
optCheck(strpos($ordered->renderScrub(), 'scrub on ovpns1') < strpos($ordered->renderScrub(), 'scrub all')
	&& str_ends_with($ordered->render(), "set hostid 0xc0ffee\n"), 'The tunnel rules precede the first-match scrub all rule.');
optCheck(PfOptions::fromInput($ordered->input())->input() === $ordered->input() && PfOptions::fromInput($ordered->input())->renderScrub() === $ordered->renderScrub()
	&& $ordered->input()['vpn_scrub'] === ['devices' => ['tun_wg0', 'ovpns1'], 'max_mss' => 1400, 'no_df' => true], 'The journal carries the tunnel set and the options.');
foreach ([['host_id' => '00000000'], ['host_id' => 'xyz'], ['host_id' => 5], ['host_id' => 'ABC'], ['vpn_scrub' => []], ['vpn_scrub' => ['devices' => ['em0'], 'no_df' => true]],
	['vpn_scrub' => ['devices' => ['tun_wg0']]], ['vpn_scrub' => ['devices' => ['tun_wg0'], 'max_mss' => 100]],
		['vpn_scrub' => ['devices' => ['tun_wg0', 'tun_wg0'], 'no_df' => true]],
	['vpn_scrub' => ['devices' => ['tun_wg0'], 'no_df' => false]], ['vpn_scrub' => ['devices' => ['tun_wg0'], 'reassemble' => true, 'extra' => 1]],
		['vpn_scrub' => ['devices' => ['tun_wg0;x'], 'no_df' => true]]] as $bad) {
	try {
		PfOptions::fromInput($bad);
		throw new RuntimeException('Accepted bad journal input ' . json_encode($bad));
	} catch (InvalidArgumentException) {
	}
}
// From the saved configuration: only enabled tunnel assignments, the default text unchanged without a tunnel or an option.
$tunnelXml = str_replace('</lan>', '</lan><opt1><enable/><if>tun_wg0</if><descr>WG</descr></opt1><opt2><if>ovpnc1</if></opt2>', $base);
$tunnelDoc = ConfigurationDocument::parse($tunnelXml);
$plainText = SavedCandidate::fromDocument($tunnelDoc)->text;
optCheck(PfOptionsConfig::tunnelDevices($tunnelDoc) === ['tun_wg0'] && PfOptionsConfig::draft($tunnelDoc)['vpn_scrubnodf'] === false,
	'Only the enabled tunnel assignment is in scope.');
PfOptionsConfig::save($tunnelDoc, ['maxmss_enable' => true, 'maxmss' => '', 'vpn_scrubnodf' => true] + PfOptionsConfig::draft($tunnelDoc));
$tunnelSaved = $tunnelDoc->saveXML();
optCheck(str_contains($tunnelSaved, '<maxmss_enable>yes</maxmss_enable>') && str_contains($tunnelSaved, '<vpn_scrubnodf>yes</vpn_scrubnodf>')
	&& !str_contains($tunnelSaved, '<maxmss>')
	&& !str_contains($tunnelSaved, 'vpn_fragment_reassemble'), 'The VPN options use the pinned elements.');
$vpnCompiled = SavedCandidate::fromDocument($tunnelDoc);
$vpnLine = "scrub on tun_wg0 all max-mss 1400 no-df fragment no reassemble\n";
optCheck(str_contains($vpnCompiled->text, $vpnLine) && str_replace($vpnLine, '', $vpnCompiled->text) === $plainText && !str_contains($vpnCompiled->text, 'ovpnc1')
	&& $vpnCompiled->input()['pf_options']['vpn_scrub'] === ['devices' => ['tun_wg0'], 'max_mss' => 1400, 'no_df' => true],
		'An enabled clamp without a value compiles to 1400 on the assigned tunnel only.');
optCheck(SavedCandidate::fromInput($vpnCompiled->ruleRevision, $vpnCompiled->natRevision, $vpnCompiled->input())->text === $vpnCompiled->text,
	'A confirmed generation replays its tunnel rules.');
PfOptionsConfig::save($tunnelDoc, ['maxmss_enable' => true, 'maxmss' => '1300', 'vpn_scrubnodf' => false, 'vpn_fragment_reassemble' => true] + PfOptionsConfig::draft($tunnelDoc));
optCheck(str_contains(SavedCandidate::fromDocument($tunnelDoc)->text, "scrub on tun_wg0 all max-mss 1300 fragment reassemble\n"),
	'A saved MSS value and reassembly reach the rule.');
$noTunnel = ConfigurationDocument::parse($base);
PfOptionsConfig::save($noTunnel, ['maxmss_enable' => true, 'maxmss' => '1300', 'vpn_scrubnodf' => true, 'vpn_fragment_reassemble' => true] + PfOptionsConfig::draft($noTunnel));
optCheck(SavedCandidate::fromDocument($noTunnel)->text === SavedCandidate::fromDocument(ConfigurationDocument::parse($base))->text
	&& PfOptionsConfig::options($noTunnel)->vpnScrub === null, 'Without a tunnel interface nothing is emitted.');
// The host identifier from System > High Availability; a malformed value is ignored as before.
$haDoc = ConfigurationDocument::parse(str_replace('</freesense>', '<hasync><pfhostid>00C0FFEE</pfhostid></hasync></freesense>', $base));
$haCompiled = SavedCandidate::fromDocument($haDoc);
optCheck($haCompiled->text === "set hostid 0x00c0ffee\n" . SavedCandidate::fromDocument(ConfigurationDocument::parse($base))->text
	&& $haCompiled->input()['pf_options'] === ['host_id' => '00c0ffee'], 'The host identifier reaches the compiled options.');
foreach (['0', '000', 'xyz', '123456789', ''] as $badHost) {
	optCheck(PfOptionsConfig::options(ConfigurationDocument::parse(
		str_replace('</freesense>', "<hasync><pfhostid>$badHost</pfhostid></hasync></freesense>", $base)))
		->hostId === null, "Ignored host identifier '$badHost'.");
}

echo "Packet filter options: defaults, rendering, validation, journal, saved configuration, disable guard, compiled text, descriptor, page, host identifier and VPN packet processing passed.\n";
