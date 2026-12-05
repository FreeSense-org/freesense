<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/*
 * W6 firewall parity with 1.2: address ranges and single-label names in aliases, alias descriptions and notes, the bulk import
 * text, rule protocols sctp, etherip, ipencap and ipv6, and the rule selectors for PPPoE and L2TP clients and interface groups.
 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dns\SearchDomain;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Firewall\Aliases\AddressAliases;
use FreeSense\Firewall\Aliases\AddressRange;
use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\Aliases\AliasImport;
use FreeSense\Firewall\EasyRule;
use FreeSense\Firewall\InterfaceSelectors;
use FreeSense\Firewall\PolicyRule;
use FreeSense\Firewall\RuleFamily;
use FreeSense\Http\Firewall\AliasForm;
use FreeSense\Http\Firewall\EasyRuleForm;
use FreeSense\Http\FormError;
use FreeSense\Network\Interfaces\WanLease;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function w6(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

function w6Refused(callable $attempt, string $message): void {
	try {
		$attempt();
	} catch (InvalidArgumentException) {
		return;
	}
	throw new RuntimeException($message);
}

// ---- Address ranges ------------------------------------------------------------------------------------------------------
w6(AddressRange::cidrs('192.168.1.1-192.168.1.254') === ['192.168.1.1', '192.168.1.2/31', '192.168.1.4/30', '192.168.1.8/29', '192.168.1.16/28',
	'192.168.1.32/27', '192.168.1.64/26', '192.168.1.128/26', '192.168.1.192/27', '192.168.1.224/28', '192.168.1.240/29', '192.168.1.248/30',
	'192.168.1.252/31', '192.168.1.254'], 'An IPv4 range becomes the shortest list of networks.');
w6(AddressRange::cidrs('10.0.0.0 - 10.0.0.255') === ['10.0.0.0/24'], 'An aligned range is one network, spaces around the dash are fine.');
w6(AddressRange::cidrs('0.0.0.0-255.255.255.255') === ['0.0.0.0/0'], 'The whole address space is one network.');
w6(AddressRange::cidrs('192.0.2.9-192.0.2.9') === ['192.0.2.9'], 'A range of one address is that host.');
w6(AddressRange::cidrs('2001:db8::1-2001:db8::2') === ['2001:db8::1', '2001:db8::2'], 'An IPv6 range of two hosts.');
w6(AddressRange::cidrs('2001:db8::-2001:db8::ffff:ffff:ffff:ffff') === ['2001:db8::/64'], 'An IPv6 range covering a /64.');
w6(AddressRange::cidrs('::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff') === ['::/0'], 'The whole IPv6 space does not loop.');
foreach (['192.0.2.9-192.0.2.1', '192.0.2.1-2001:db8::1', '192.0.2.0/24-192.0.2.9', '192.0.2.1-', '-192.0.2.1', 'a-b', '192.0.2.1-192.0.2.300'] as $bad) {
	w6(AddressRange::cidrs($bad) === null, "Refused range: $bad");
}
w6(AddressAliases::validMember('192.0.2.1-192.0.2.9') && !AddressAliases::validMember('192.0.2.9-192.0.2.1'), 'A range is a valid member only when ordered.');

// ---- Single-label host names ---------------------------------------------------------------------------------------------
w6(AddressAliases::hostname('Printer') === 'printer' && AddressAliases::hostname('nas-1.') === 'nas-1', 'A single-label name is a host name.');
foreach (['any', 'self', '123', '1-2', 'a_b c', '-x', ''] as $bad) {
	w6(AddressAliases::hostname($bad) === null, "Not a host name: $bad");
}
w6(AddressAliases::hostname('printer', false) === null && AddressAliases::hostname('a.example', false) === 'a.example',
	'Downloaded lists keep requiring a full name.');
w6(SearchDomain::parse("# comment\nnameserver 127.0.0.1\nsearch Lab.Example. other.example\n") === 'lab.example', 'The first search domain is used.');
w6(SearchDomain::parse("domain lan\nsearch x.y\n") === 'lan' && SearchDomain::parse("nameserver ::1\n") === '' && SearchDomain::parse("search bad_domain!\n") === '',
	'domain lines count; a missing or invalid domain is none.');
w6(SearchDomain::qualify('nas', 'lab.example') === 'nas.lab.example' && SearchDomain::qualify('nas.example', 'lab.example') === 'nas.example'
	&& SearchDomain::qualify('nas', '') === 'nas', 'Only a single label gets the search domain.');

// ---- Catalog: ranges, names, description and notes -----------------------------------------------------------------------
$doc = ConfigurationDocument::parse('<freesense format="2.0"><interfaces/></freesense>');
$revision = AliasCatalog::Addresses->draft($doc)['revision'];
$view = AliasCatalog::Addresses->put($doc, $revision, 'Printers', ['192.0.2.1-192.0.2.6', 'printer', '2001:db8::/32'], 'Floor 2', ['the range', 'by name', '']);
$alias = $view['aliases'][0];
w6($alias['members'] === ['192.0.2.1', '192.0.2.2/31', '192.0.2.4/31', '192.0.2.6', 'printer', '2001:db8::/32'], 'Range expanded in place: ' . json_encode($alias['members']));
w6($alias['descr'] === 'Floor 2' && $alias['details'] === ['the range', 'the range', 'the range', 'the range', 'by name', ''], 'Notes follow their members: ' . json_encode($alias['details'] ?? null));
$xml = $doc->saveXML();
w6(str_contains($xml, '<descr>Floor 2</descr>') && substr_count($xml, '<detail') === 6, 'Description and notes are stored beside the members.');
w6(AliasCatalog::Addresses->draft($doc) === $view, 'The stored alias reads back unchanged.');
w6(AliasCatalog::Addresses->put($doc, $view['revision'], 'Printers', ['192.0.2.1-192.0.2.6', 'printer', '2001:db8::/32'], 'Floor 2', ['the range', 'by name', ''])
	=== $view, 'Saving the same alias again changes nothing.');
$plain = AliasCatalog::Addresses->put($doc, $view['revision'], 'Plain', ['192.0.2.200']);
w6(!isset($plain['aliases'][0]['descr']) && !isset($plain['aliases'][0]['details']) && ($plain['aliases'][1]['descr'] ?? '') === 'Floor 2', 'An alias without notes has the record it always had: ' . json_encode($plain['aliases']));
$tables = AliasCatalog::Addresses->forRules($doc, [['source' => '@Printers', 'destination' => 'any']]);
w6(in_array('192.0.2.4/31', $tables['Printers'], true) && in_array('printer', $tables['Printers'], true), 'Rules resolve the expanded members.');
foreach ([['members' => ['192.0.2.1-192.0.2.4', '192.0.2.1'], 'why' => 'overlapping duplicate'], ['members' => ['192.0.2.9-192.0.2.1'], 'why' => 'reversed range'],
	['members' => ['any'], 'why' => 'reserved word'], ['members' => ['a'], 'details' => ['x', 'y'], 'why' => 'note count'],
	['members' => ['a'], 'details' => ["x|y"], 'why' => 'pipe in note'], ['members' => ['a'], 'descr' => "x\ny", 'why' => 'newline in description'],
	['members' => ['a'], 'descr' => str_repeat('x', 256), 'why' => 'long description']] as $bad) {
	w6Refused(fn() => AliasCatalog::Addresses->put($doc, $plain['revision'], 'Bad', $bad['members'], $bad['descr'] ?? '', $bad['details'] ?? []), 'Accepted: ' . $bad['why']);
}
// A port alias keeps its description too.
$ports = AliasCatalog::Ports->put($doc, AliasCatalog::Ports->draft($doc)['revision'], 'Web', ['80', '8000:8010'], 'Web ports');
w6($ports['aliases'][0]['descr'] === 'Web ports', 'A port alias has a description.');

// ---- Bulk import text ----------------------------------------------------------------------------------------------------
[$members, $notes] = AliasImport::parse("# list\n192.0.2.7 ; mail server\n\n198.51.100.0/24   # office\n203.0.113.1 - 203.0.113.9\nhost.example\tweb frontend\nnas\n");
w6($members === ['192.0.2.7', '198.51.100.0/24', '203.0.113.1-203.0.113.9', 'host.example', 'nas'], 'Import members: ' . json_encode($members));
w6($notes === ['mail server', 'office', '', 'web frontend', ''], 'Import notes: ' . json_encode($notes));
foreach (['', "# only a comment\n\n", str_repeat('x', AliasImport::MAX_BYTES + 1), "\xff\xfe"] as $bad) {
	try {
		AliasImport::parse($bad);
		throw new RuntimeException('Accepted an unusable import text.');
	} catch (InvalidField $error) {
		w6($error->field === 'text', 'The import error belongs to the text field.');
	}
}
$imported = AliasCatalog::Addresses->put($doc, $plain['revision'], 'Imported', $members, 'Imported list', $notes);
$entry = array_find($imported['aliases'], static fn(array $item): bool => $item['name'] === 'Imported');
w6(count($entry['members']) === 8 && in_array('203.0.113.8/31', $entry['members'], true), 'The import expands its range: ' . json_encode($entry['members']));

// Editing the members keeps the note of each member that stays; an explicit list replaces them.
$kept = AliasCatalog::Addresses->put($doc, $imported['revision'], 'Imported', ['192.0.2.7', 'nas', '192.0.2.99'], 'Renamed list');
$entry = array_find($kept['aliases'], static fn(array $item): bool => $item['name'] === 'Imported');
w6($entry['details'] === ['mail server', '', ''] && $entry['descr'] === 'Renamed list', 'Notes stay with their members: ' . json_encode($entry));
$cleared = AliasCatalog::Addresses->put($doc, $kept['revision'], 'Imported', ['192.0.2.7'], '', ['']);
w6(!isset(array_find($cleared['aliases'], static fn(array $item): bool => $item['name'] === 'Imported')['details']), 'An explicit empty note removes it.');

// The alias commands: save with a description, import a list, refuse a name in use, keep unrelated sections.
$directory = sys_get_temp_dir() . '/freesense-alias-w6-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$store->save('<freesense format="2.0"><interfaces/><other keep="yes">untouched</other></freesense>');
	$authorize = static function (): void {};
	$revision = static fn(): string => AliasCatalog::Addresses->draft($store->document())['revision'];
	$schema = AliasForm::Import->schema($store->document());
	w6(array_keys($schema['fields']) === ['revision', 'name', 'descr', 'text'] && $schema['path'] === '/api/v1/firewall/aliases/import', 'The import command has its own fields.');
	w6(array_keys(AliasForm::Save->schema()['fields']) === ['revision', 'name', 'descr', 'members'], 'Saving takes the description and keeps the notes of the members that stay.');
	AliasForm::Import->execute($store, ['revision' => $revision(), 'name' => 'Blocked', 'descr' => 'From a list', 'text' => "192.0.2.1-192.0.2.4 # lab
198.51.100.7
"], $authorize);
	$list = AliasCatalog::Addresses->draft($store->document())['aliases'][0];
	w6($list['members'] === ['192.0.2.1', '192.0.2.2/31', '192.0.2.4', '198.51.100.7'] && $list['descr'] === 'From a list'
		&& $list['details'] === ['lab', 'lab', 'lab', ''], 'The import saves the alias: ' . json_encode($list));
	foreach ([['name' => 'blocked', 'text' => '192.0.2.9'], ['name' => 'Empty', 'text' => "# nothing
"], ['name' => 'Wrong', 'text' => 'bad!name']] as $bad) {
		try {
			AliasForm::Import->execute($store, ['revision' => $revision()] + $bad, $authorize);
			throw new RuntimeException('Accepted the import ' . json_encode($bad));
		} catch (FormError $error) {
			w6($error->status === 422 || $error->status === 400, 'A refused import is a field error.');
		}
	}
	AliasForm::Save->execute($store, ['revision' => $revision(), 'name' => 'Blocked', 'members' => ['192.0.2.1', '198.51.100.7'], 'descr' => ''], $authorize);
	$saved = AliasCatalog::Addresses->draft($store->document())['aliases'][0];
	w6($saved['members'] === ['192.0.2.1', '198.51.100.7'] && $saved['details'] === ['lab', ''] && !isset($saved['descr']), 'The editor keeps the notes of the members that stay.');
	w6(str_contains($store->read(), '<other keep="yes">untouched</other>'), 'Unrelated sections are untouched.');
} finally {
	array_map(unlink(...), glob($directory . '/*') ?: []);
	@rmdir($directory);
}

// ---- 1.2 import: ranges, names, description and notes --------------------------------------------------------------------
$full = (string)file_get_contents(__DIR__ . '/fixtures/legacy-1.2/firewall-config.xml');
$ranges = [];
for ($i = 0; $i < 32; $i++) {
	$prefix = '2001:' . dechex($i) . ':';
	$ranges[] = $prefix . ':1-' . $prefix . 'ffff:ffff:ffff:ffff:ffff:fffe';
}
$tooLarge = str_replace('<aliases>', '<aliases><alias><name>oversized</name><type>network</type><address>'
	. implode(' ', $ranges) . '</address></alias>', $full);
$report = ConfigurationImporter12::analyse($tooLarge)['report'];
w6(str_contains(implode(' ', $report['unsupported']), 'more than ' . AddressAliases::MAX_MEMBERS . ' entries'),
	'The importer refuses ranges whose expanded members exceed the alias limit.');
$compile = static function (string $xml): SavedCandidate {
	$lease = static fn(DOMDocument $document): WanLease => WanLease::observation("lease {\n  interface \"em0\";\n  fixed-address 198.18.0.2;\n"
		. "  option subnet-mask 255.255.255.0;\n  option routers 198.18.0.1;\n  expire 4 2099/01/01 00:00:00;\n}\n",
		'em0', '198.18.0.2', 24, '198.18.0.1', time());
	return SavedCandidate::fromDocument(ConfigurationDocument::parse($xml), observe: $lease,
		lookup: static fn(array $names): array => array_fill_keys($names, [4 => ['192.0.2.80'], 6 => []]));
};
$lines = static fn(SavedCandidate $candidate): array => array_map(
	static fn(string $line): string => (string)preg_replace('/ label "[^"]*"| ridentifier [0-9]+/', '', $line), explode("\n", $candidate->text));
$aliases = '<alias><name>lab_range</name><type>host</type><address>192.0.2.10-192.0.2.13 fileserver web_servers</address><descr>Lab</descr>'
	. '<detail>pool||the server||the web</detail></alias>'
	. '<alias><name>v6_range</name><type>host</type><address>2001:db8::1-2001:db8::3</address></alias>';
$pppoe = '<pppoes><pppoe><mode>server</mode><interface>opt1</interface><remoteip>10.10.0.7</remoteip><pppoe_subnet>24</pppoe_subnet>'
	. '<localip>10.10.1.1</localip><n_pppoe_units>10</n_pppoe_units><pppoeid>1</pppoeid></pppoe></pppoes>'
	. '<l2tp><mode>server</mode><interface>wan</interface><remoteip>10.20.0.0</remoteip><l2tp_subnet>28</l2tp_subnet><localip>10.20.1.1</localip></l2tp>';
$rule = static fn(string $protocol, string $source, string $destination, string $descr, string $family = 'inet'): string
	=> "<rule><type>pass</type><interface>lan</interface><ipprotocol>$family</ipprotocol><protocol>$protocol</protocol>$source$destination<descr>$descr</descr></rule>";
$any = '<source><any></any></source>';
$rules = $rule('sctp', $any, '<destination><address>lab_range</address><port>5060</port></destination>', 'W6 sctp')
	. $rule('ipencap', $any, '<destination><address>lab_range</address></destination>', 'W6 ipip')
	. $rule('ipv6', $any, '<destination><any></any></destination>', 'W6 6in4')
	. $rule('etherip', $any, '<destination><any></any></destination>', 'W6 eoip')
	. $rule('tcp', '<source><network>pppoe</network></source>', '<destination><address>web_servers</address><port>443</port></destination>', 'W6 pppoe clients')
	. $rule('udp', '<source><network>l2tp</network></source>', '<destination><network>(self)</network><port>53</port></destination>', 'W6 l2tp clients')
	. $rule('tcp', '<source><network>INSIDE</network><not></not></source>', '<destination><any></any><port>22</port></destination>', 'W6 group net');
$source = str_replace('</aliases>', $aliases . '</aliases>', $full);
$source = str_replace('<ifgroups>', $pppoe . '<ifgroups>', $source);
$source = str_replace('<filter>', '<filter>' . $rules, $source);
$result = ConfigurationImporter12::import($source);
w6($result['report']['unsupported'] === [], 'The aliases and rules convert: ' . implode(' | ', $result['report']['unsupported']));
$imported = ConfigurationDocument::parse($result['xml']);
$aliasView = array_column(AliasCatalog::Addresses->draft($imported)['aliases'], null, 'name');
w6($aliasView['lab_range']['members'] === ['192.0.2.10/31', '192.0.2.12/31', 'fileserver', '@web_servers'], 'Imported members: ' . json_encode($aliasView['lab_range']['members']));
w6($aliasView['lab_range']['descr'] === 'Lab' && $aliasView['lab_range']['details'] === ['pool', 'pool', 'the server', 'the web'], 'Imported notes: ' . json_encode($aliasView['lab_range']));
w6($aliasView['v6_range']['members'] === ['2001:db8::1', '2001:db8::2/127'], 'An IPv6 range imports: ' . json_encode($aliasView['v6_range']['members']));
w6(($aliasView['web_servers']['descr'] ?? '') === 'Web servers' && ($aliasView['web_servers']['details'] ?? []) === ['one', 'two'],
	'The fixture alias keeps its description and notes.');
$stored = array_column(StoredPolicy::fromDocument($imported)['rules'], null, 'description');
foreach (['W6 sctp' => 'sctp', 'W6 ipip' => 'ipencap', 'W6 6in4' => 'ipv6', 'W6 eoip' => 'etherip'] as $description => $protocol) {
	w6(($stored[$description]['protocol'] ?? '') === $protocol, "The rule \"$description\" keeps its protocol.");
}
w6($stored['W6 sctp']['destination_port'] === 5060, 'An SCTP rule keeps its port.');
w6($stored['W6 pppoe clients']['source'] === 'clients:pppoe' && $stored['W6 l2tp clients']['source'] === 'clients:l2tp'
	&& str_starts_with($stored['W6 group net']['source'], 'network:group:') && $stored['W6 group net']['source_not'] === true, 'The client and group selectors are stored.');
$text = $lines($compile($result['xml']));
$has = static function (string $pattern) use ($text): void {
	w6(array_any($text, static fn(string $line): bool => preg_match($pattern, $line) === 1), "Missing $pattern\n" . implode("\n", $text));
};
$has('/^pass in quick on em1 inet proto sctp from any to <[^>]+> port 5060 /');
$has('/^pass in quick on em1 inet proto ipencap from any to <[^>]+> /');
$has('/^pass in quick on em1 inet proto ipv6 from any to any /');
$has('/^pass in quick on em1 inet proto etherip from any to any /');
$has('/^pass in quick on em1 inet proto tcp from \{ 10\.10\.0\.0\/24 \} to <[^>]+> port 443 /');
$has('/^pass in quick on em1 inet proto udp from \{ 10\.20\.0\.0\/28 \} to \(self\) port 53 /');
$has('/^pass in quick on em1 inet proto tcp from ! \{ \(em1:network\), \(em2:network\) \} to any port 22 /');

// ---- The editor's records ------------------------------------------------------------------------------------------------
$record = ['action' => 'pass', 'source' => 'any', 'destination' => 'any'];
w6(PolicyRule::fromRecord($record + ['protocol' => 'sctp', 'destination_port' => 5060], 1)->protocol === 'sctp', 'SCTP matches ports.');
foreach (['etherip', 'ipencap', 'ipv6'] as $protocol) {
	w6(PolicyRule::fromRecord($record + ['protocol' => $protocol], 1)->protocol === $protocol, "$protocol is a rule protocol.");
	w6Refused(fn() => PolicyRule::fromRecord($record + ['protocol' => $protocol, 'destination_port' => 80], 1), "$protocol has no ports.");
}
w6Refused(fn() => PolicyRule::fromRecord($record + ['protocol' => 'sctp', 'tcp_flags_any' => true], 1), 'TCP flags need TCP.');
w6(PolicyRule::fromRecord($record + ['protocol' => 'sctp', 'state_timeout' => 600], 1)->options?->record()['state_timeout'] === 600, 'SCTP takes a state timeout.');
foreach (['clients:pppoe', 'clients:l2tp', 'network:group:' . str_repeat('a', 32), 'network:lan', 'address:wan', 'self'] as $selector) {
	w6(PolicyRule::fromRecord(['source' => $selector] + $record, 1)->source === $selector, "$selector is a rule selector.");
}
w6Refused(fn() => PolicyRule::fromRecord(['source' => 'clients:pppoe', 'family' => 'inet6'] + $record, 1), 'Client pools are IPv4 only.');
foreach (['clients:ppp', 'clients:', 'network:group:xyz', 'network:group:' . str_repeat('a', 31), 'network:pppoe'] as $bad) {
	w6Refused(fn() => PolicyRule::fromRecord(['source' => $bad] + $record, 1), "Refused selector $bad");
}
w6(!InterfaceSelectors::stored('clients:pppoe') && InterfaceSelectors::ruleOnly('clients:pppoe') && InterfaceSelectors::native('{ (em1:network), (em2:network) }')
	&& InterfaceSelectors::native('{ 10.0.0.0/24, 10.1.0.0/28 }') && !InterfaceSelectors::native('{ (em1:network); drop }') && !InterfaceSelectors::native('{ }'),
	'Translation mappings do not take the rule-only selectors; the native forms are closed.');
w6(!RuleFamily::Ipv6->accepts('clients:l2tp') && RuleFamily::Ipv4->accepts('clients:l2tp') && RuleFamily::Ipv6->accepts('network:group:' . str_repeat('b', 32)),
	'The family decides the pools.');

// A rule that names clients of a server that is not enabled stops the policy instead of matching nothing.
$none = str_replace('<pppoes>', '<pppoes_off>', str_replace('</pppoes>', '</pppoes_off>', $result['xml']));
w6Refused(fn() => $compile($none), 'Client selectors without their server are refused at compile time.');
// ---- EasyRule ------------------------------------------------------------------------------------------------------------
$directory = sys_get_temp_dir() . '/freesense-easyrule-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$store->save($result['xml']);
	$easy = static fn(callable $run): array => $store->editDocument(static fn(DOMDocument $document): array => $run($document));
	$view = static fn(): array => StoredPolicy::fromDocument($store->document())['rules'];
	$before = count($view());
	$first = $easy(static fn(DOMDocument $document): array => EasyRule::block($store, $document, '192.0.2.77', 'lan', 1796000000));
	w6($first === ['alias' => 'EasyRuleBlockHostsLAN', 'interface' => 'lan', 'host' => '192.0.2.77', 'added' => true, 'rules' => 1], 'Block result: ' . json_encode($first));
	$alias = array_find(AliasCatalog::Addresses->draft($store->document())['aliases'], static fn(array $item): bool => $item['name'] === 'EasyRuleBlockHostsLAN');
	w6($alias['members'] === ['192.0.2.77'] && $alias['descr'] === 'Blocked via EasyRule' && $alias['details'] === ['Entry added ' . gmdate('r', 1796000000)], 'The host is in the alias with the time: ' . json_encode($alias));
	$top = $view();
	w6(count($top) === $before + 1 && $top[0]['action'] === 'block' && $top[0]['source'] === '@EasyRuleBlockHostsLAN' && $top[0]['destination'] === 'any'
		&& ($top[0]['interface'] ?? 'lan') === 'lan' && $top[0]['description'] === 'Blocked via EasyRule' && $top[0]['enabled'] === true, 'The block rule is on top: ' . json_encode($top[0]));
	$again = $easy(static fn(DOMDocument $document): array => EasyRule::block($store, $document, '192.0.2.77', 'LAN', 1796000100));
	w6($again['added'] === false && $again['rules'] === 0 && count($view()) === $before + 1, 'Blocking the same host again changes nothing.');
	$second = $easy(static fn(DOMDocument $document): array => EasyRule::block($store, $document, '[2001:db8::5]', 'em1', 1796000200));
	w6($second['interface'] === 'lan' && $second['host'] === '2001:db8::5' && $second['rules'] === 1, 'A device name finds the role: ' . json_encode($second));
	$alias = array_find(AliasCatalog::Addresses->draft($store->document())['aliases'], static fn(array $item): bool => $item['name'] === 'EasyRuleBlockHostsLAN');
	w6($alias['members'] === ['192.0.2.77', '2001:db8::5'] && count($alias['details']) === 2 && str_starts_with($alias['details'][1], 'Entry added '), 'Both families share one alias.');
	$top = $view();
	w6($top[0]['family'] === 'inet6' && $top[0]['source'] === '@EasyRuleBlockHostsLAN' && ($top[1]['family'] ?? 'inet') === 'inet', 'One block rule per family, the newest first.');
	$net = $easy(static fn(DOMDocument $document): array => EasyRule::block($store, $document, '198.51.100.0/24', 'INSIDE', 1796000300));
	w6($net['alias'] === 'EasyRuleBlockHostsINSIDE' && str_starts_with($net['interface'], 'group:'), 'An interface group has its own alias: ' . json_encode($net));
	foreach ([['not an address', 'lan', 'host'], ['192.0.2.1/24', 'lan', 'host'], ['192.0.2.1', 'nosuch', 'interface'], ['192.0.2.1', 'opt2', 'interface']] as [$host, $interface, $field]) {
		try {
			$easy(static fn(DOMDocument $document): array => EasyRule::block($store, $document, $host, $interface, 1));
			throw new RuntimeException("Accepted the block of $host on $interface.");
		} catch (InvalidField $error) {
			w6($error->field === $field, "The refusal of $host on $interface names $field.");
		}
	}
	$count = count($view());
	$pass = $easy(static fn(DOMDocument $document): array => EasyRule::pass($store, $document, 'lan', 'tcp', '192.0.2.5', '203.0.113.9', 443));
	$rules = $view();
	$last = $rules[count($rules) - 1];
	w6($pass['rules'] === 1 && count($rules) === $count + 1 && $last['action'] === 'pass' && $last['source'] === '192.0.2.5' && $last['destination'] === '203.0.113.9'
		&& $last['protocol'] === 'tcp' && $last['destination_port'] === 443 && $last['description'] === 'Passed via EasyRule', 'The pass rule is at the end: ' . json_encode($last));
	$easy(static fn(DOMDocument $document): array => EasyRule::pass($store, $document, 'lan', 'icmp6', '2001:db8::1', 'any', null));
	$last = $view()[$count + 1];
	w6($last['family'] === 'inet6' && $last['protocol'] === 'icmp' && $last['icmp_types'] === [128] && $last['destination'] === 'any', 'An ICMP pass allows echo requests: ' . json_encode($last));
	foreach ([['lan', 'tcp', '192.0.2.5', '2001:db8::1', null, 'destination'], ['lan', 'icmp', '192.0.2.5', '192.0.2.6', 7, 'destination_port'],
		['lan', 'gre', '192.0.2.5', '192.0.2.6', null, 'protocol'], ['lan', 'tcp', 'host', '192.0.2.6', null, 'source'], ['lan', 'tcp', '192.0.2.5', '192.0.2.6', 70000, 'destination_port']] as [$interface, $protocol, $source, $destination, $port, $field]) {
		try {
			$easy(static fn(DOMDocument $document): array => EasyRule::pass($store, $document, $interface, $protocol, $source, $destination, $port));
			throw new RuntimeException("Accepted the pass $protocol $source $destination.");
		} catch (InvalidField $error) {
			w6($error->field === $field, "The refusal of the pass $protocol $source $destination names $field, not {$error->field}.");
		}
	}
	// The compiled policy has the block on top for its interface, before the rules that were there.
	$compiled = $lines($compile($store->read()));
	$block = array_values(array_filter($compiled, static fn(string $line): bool => str_starts_with($line, 'block drop in quick on em1 inet from <')));
	w6(count($block) >= 1, 'The saved block compiles: ' . implode("\n", $compiled));
	$firstPass = array_search(true, array_map(static fn(string $line): bool => str_starts_with($line, 'pass in quick on em1 ') && str_contains($line, ' tag FS_LAN_PASS '), $compiled), true);
	w6($firstPass === false || array_search($block[0], $compiled, true) < $firstPass, 'The block comes before the first user pass of the interface.');
	// The command line does the same, from the same owner.
	$cli = static function (array $args) use ($directory): array {
		$process = proc_open([PHP_BINARY, dirname(__DIR__) . '/src/usr/local/sbin/freesense-easyrule', ...$args], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes,
			env_vars: ['FREESENSE_CONFIG_DIR' => $directory] + getenv());
		$out = stream_get_contents($pipes[1]);
		$err = stream_get_contents($pipes[2]);
		return [proc_close($process), $out, $err];
	};
	[$code, $out] = $cli(['block', 'lan', '192.0.2.99']);
	w6($code === 0 && json_decode($out, true)['host'] === '192.0.2.99', 'The console blocks a host.');
	[$code, $out] = $cli(['pass', 'lan', 'udp', '192.0.2.5', '192.0.2.53', '53']);
	w6($code === 0 && json_decode($out, true)['rules'] === 1, 'The console passes traffic.');
	foreach ([['block', 'lan'], ['pass', 'lan', 'tcp'], ['pass', 'lan', 'tcp', '1.1.1.1', '2.2.2.2', 'x'], ['allow', 'lan', '1.1.1.1']] as $bad) {
		w6($cli($bad)[0] === 64, 'The console refuses ' . implode(' ', $bad));
	}
	w6($cli(['block', 'lan', 'bad!'])[0] === 1, 'The console refuses an invalid host.');
} finally {
	array_map(unlink(...), glob($directory . '/*') ?: []);
	@rmdir($directory);
}
w6(EasyRuleForm::Block->permission() === ApiPermission::EasyRule && ApiPermission::EasyRule->scopeArea() === 'firewall.rules'
	&& ApiPermission::EasyRule->value === 'firewall.easyrule:write', 'EasyRule has its own grant under the rules scope.');
w6(array_keys(EasyRuleForm::Block->schema()['fields']) === ['interface', 'host'] && array_keys(EasyRuleForm::Pass->schema()['fields'])
	=== ['interface', 'protocol', 'source', 'destination', 'destination_port'] && EasyRuleForm::Pass->schema()['fields']['destination_port']['required'] === false, 'The EasyRule commands.');
echo "AliasRangesAndSelectorsTest ok\n";
