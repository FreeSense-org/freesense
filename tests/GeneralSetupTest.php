<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\CorePages;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\System\GeneralSetupForm;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\ScalarInput;
use FreeSense\System\ApplyStep;
use FreeSense\System\CommandOutput;
use FreeSense\System\DnsGatewayCatalog;
use FreeSense\System\DnsServerEntry;
use FreeSense\System\GeneralApply;
use FreeSense\System\GeneralSettings;
use FreeSense\System\GeneralSettingsEditor;
use FreeSense\System\GeneralSetupService;
use FreeSense\System\LoginPage;
use FreeSense\System\NameResolution;
use FreeSense\System\TimeServers;
use FreeSense\System\TimezoneCatalog;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function gs(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

function gsRefuses(callable $run, string $field, string $contains = ''): void {
	try {
		$run();
	} catch (InvalidField $error) {
		gs($error->field === $field && str_contains($error->getMessage(), $contains), "Wrong refusal {$error->field}: {$error->getMessage()} (wanted $field $contains).");
		return;
	}
	throw new RuntimeException("Expected a refusal on $field ($contains).");
}

function gsRemove(string $path): void {
	if (is_link($path) || is_file($path)) {
		unlink($path);
	} elseif (is_dir($path)) {
		foreach (scandir($path) as $entry) if ($entry !== '.' && $entry !== '..') gsRemove($path . '/' . $entry);
		rmdir($path);
	}
}

$temp = sys_get_temp_dir() . '/fs-general-setup-' . bin2hex(random_bytes(8));
mkdir($temp, 0700);
try {
	// ---- A synthetic Development 1.2 configuration goes through the real importer ---------------------------------------------
	$imported = ConfigurationImporter12::import((string)file_get_contents(__DIR__ . '/fixtures/legacy-1.2/general-setup-config.xml'));
	gs($imported['report']['unsupported'] === [] && str_contains(implode(' ', $imported['report']['notes']), 'Dashboard layout'), 'The importer report changed.');
	$gatewayId = str_repeat('ab', 16);
	$xml = str_replace('</freesense>', '<static_routing><gateway><id>' . $gatewayId . '</id><enabled>1</enabled><name>WAN2_GW</name><role>wan</role>'
		. '<address>198.51.100.9</address></gateway></static_routing></freesense>', $imported['xml']);
	$document = ConfigurationDocument::parse($xml);

	// Time zones come from an injected directory.
	$zones = $temp . '/zoneinfo';
	foreach (['Europe/Berlin', 'America/Argentina/Buenos_Aires', 'Etc/UTC', 'Etc/GMT', 'Etc/GMT+5', 'Etc/GMT-14', 'UTC', 'posix/Europe/Berlin'] as $zone) {
		if (!is_dir(dirname("$zones/$zone"))) mkdir(dirname("$zones/$zone"), 0700, true);
		file_put_contents("$zones/$zone", 'x');
	}
	file_put_contents("$zones/zone.tab", 'x');
	file_put_contents("$zones/posixrules", 'x');
	mkdir("$zones/Etc/Directory", 0700);
	symlink("$zones/Etc/UTC", "$zones/Etc/Link");
	$catalog = new TimezoneCatalog($zones);
	gs($catalog->names() === ['America/Argentina/Buenos_Aires', 'Etc/GMT', 'Etc/GMT+5', 'Etc/GMT-14', 'Etc/UTC', 'Europe/Berlin', 'UTC'],
		'The timezone list must hold regular capitalised files up to three levels: ' . json_encode($catalog->names()));
	gs($catalog->contains('Europe/Berlin') && !$catalog->contains('Mars/Base') && !$catalog->contains('Europe') && !$catalog->contains('../etc/passwd')
		&& !$catalog->contains('Etc/Link') && !$catalog->contains('europe/Berlin') && !$catalog->contains("Etc/UTC\n"), 'Timezone membership is wrong.');
	gs(TimezoneCatalog::label('Etc/GMT+5') === 'Etc/GMT+5 (5 hours BEHIND GMT)' && TimezoneCatalog::label('Etc/GMT-14') === 'Etc/GMT-14 (14 hours AHEAD of GMT)'
		&& TimezoneCatalog::label('Etc/GMT-1') === 'Etc/GMT-1 (1 hour AHEAD of GMT)' && TimezoneCatalog::label('Etc/GMT') === 'Etc/GMT'
		&& TimezoneCatalog::label('Etc/GMT+0') === 'Etc/GMT+0' && TimezoneCatalog::label('Europe/Berlin') === 'Europe/Berlin', 'Etc/GMT labels are wrong.');

	// ---- The read model keeps the pinned element semantics -----------------------------------------------------------------------
	$settings = GeneralSettings::fromDocument($document);
	gs($settings->hostname === 'edge1' && $settings->domain === 'lab.example' && $settings->fqdn() === 'edge1.lab.example', 'Identity was not read.');
	gs($settings->dnsServers == [new DnsServerEntry('192.0.2.53'), new DnsServerEntry('2001:db8::53', 'dns.example.net', 'WAN_DHCP'),
		new DnsServerEntry('203.0.113.9')], 'DNS servers must pair with their 1-based gateway and host elements.');
	gs($settings->dnsAllowOverride && $settings->dnsResolution === 'remote' && $settings->timezone === 'Europe/Berlin'
		&& $settings->timeServers->hosts === ['pool.ntp.org', 'time.example.net'] && $settings->language === 'fr_FR', 'Localisation was not read.');
	gs($settings->gui->interfacesSort && $settings->gui->requireStateFilter && !$settings->gui->requireFirewallInterface && !$settings->gui->disableRowDragging
		&& $settings->login->showHost && !$settings->login->hideVersion && $settings->login->message === 'Authorized use only', 'GUI defaults or login page were not read.');
	$record = $settings->record();
	gs(!array_key_exists('webguileftcolumnhyper', $record) && !array_key_exists('logincss', $record), 'Dropped options must not be exposed.');
	$before = GeneralSettings::fromDocument($document);
	gs($before->revision() === $settings->revision() && preg_match('/\A[0-9a-f]{64}\z/', $settings->revision()) === 1, 'The revision is not stable.');
	$blank = GeneralSettings::fromDocument(ConfigurationDocument::parse('<freesense format="2.0"><system/></freesense>'));
	gs($blank->timezone === 'Etc/UTC' && $blank->timeServers->hosts === ['pool.ntp.org'] && $blank->language === 'en_US' && $blank->dnsServers === [], 'Defaults are wrong.');
	gs(GeneralSettings::fromDocument(ConfigurationDocument::parse('<freesense format="2.0"/>'))->hostname === '', 'A missing system section must read as empty.');
	gs(LoginPage::decode('!!!not base64!!!') === '' && LoginPage::decode(base64_encode("\xff\xfe")) === '', 'A damaged login message must read as empty.');

	// ---- Gateways and connected networks come from the saved routing configuration ---------------------------------------------------
	$gateways = DnsGatewayCatalog::fromDocument($document);
	gs(array_keys($gateways->gateways) === ['WAN default IPv4', 'WAN2_GW'] && $gateways->family('WAN2_GW') === 4 && $gateways->nextHop('WAN2_GW') === '198.51.100.9'
		&& $gateways->labels()['WAN2_GW'] === 'WAN2_GW - WAN - 198.51.100.9' && !$gateways->has('WAN_DHCP'), 'Gateway catalogue: ' . json_encode($gateways->gateways));
	gs($gateways->connectedNetwork('192.0.2.77') === '192.0.2.0/24' && $gateways->connectedNetwork('198.51.100.200') === '198.51.100.0/24'
		&& $gateways->connectedNetwork('203.0.113.9') === null && $gateways->connectedNetwork('2001:db8::1') === null, 'Connected networks are wrong.');
	$scoped = new DnsGatewayCatalog(['L' => ['address' => 'fe80::1', 'family' => 6, 'role' => 'wan', 'device' => 'em0'],
		'G' => ['address' => '2001:db8::1', 'family' => 6, 'role' => 'wan', 'device' => 'em0']]);
	gs($scoped->nextHop('L') === 'fe80::1%em0' && $scoped->nextHop('G') === '2001:db8::1' && $scoped->nextHop('missing') === null, 'A link-local gateway needs its scope.');
	gs((new DnsGatewayCatalog())->labels() === [] && DnsGatewayCatalog::fromDocument(ConfigurationDocument::parse('<freesense format="2.0"/>'))
		->gateways === [], 'Without routing there are no gateways.');

	// ---- Validation -----------------------------------------------------------------------------------------------------------------
	$editor = new GeneralSettingsEditor($catalog);
	$valid = $settings->record();
	$valid['language'] = 'en_US';
	$check = static fn(array $change, ?DnsGatewayCatalog $g = null): GeneralSettings => $editor->validated($change + $valid, $settings, $g ?? $gateways);
	gs($check([])->language === 'en_US', 'The base record must validate.');
	foreach ([
		['hostname' => '', 'f' => 'hostname', 'm' => 'Enter the host name'],
		['hostname' => 'edge.lab', 'f' => 'hostname', 'm' => 'without the domain part'],
		['hostname' => '-edge', 'f' => 'hostname', 'm' => "'-'"], ['hostname' => 'edge-', 'f' => 'hostname', 'm' => "'-'"],
		['hostname' => 'ed_ge', 'f' => 'hostname', 'm' => 'letters, digits'], ['hostname' => str_repeat('a', 64), 'f' => 'hostname', 'm' => 'letters, digits'],
		['hostname' => 'edge host', 'f' => 'hostname', 'm' => 'letters, digits'],
		['domain' => '', 'f' => 'domain', 'm' => 'Enter the domain'], ['domain' => '.lab', 'f' => 'domain', 'm' => "'.'"],
		['domain' => '-lab.example', 'f' => 'domain', 'm' => "'-'"], ['domain' => 'lab..example', 'f' => 'domain', 'm' => "'.'"],
		['domain' => 'lab.example.', 'f' => 'domain', 'm' => "'.'"], ['domain' => 'lab example', 'f' => 'domain', 'm' => "'.'"],
		['domain' => str_repeat(str_repeat('d', 63) . '.', 3) . str_repeat('e', 57), 'hostname' => 'host', 'f' => 'domain', 'm' => "'.'"],
		['dns_resolution' => 'both', 'f' => 'dns_resolution', 'm' => 'Select'],
		['timezone' => 'Mars/Base', 'f' => 'timezone', 'm' => 'Select a timezone'], ['timezone' => '../etc/passwd', 'f' => 'timezone', 'm' => 'Select a timezone'],
		['timezone' => 'Europe', 'f' => 'timezone', 'm' => 'Select a timezone'], ['timezone' => '', 'f' => 'timezone', 'm' => 'Select a timezone'],
		['language' => 'fr_FR', 'f' => 'language', 'm' => 'available languages'], ['language' => '', 'f' => 'language', 'm' => 'available languages'],
		['timeservers' => [], 'f' => 'timeservers', 'm' => 'between 1 and 16'],
			['timeservers' => array_map(static fn(int $n): string => "ntp$n.example", range(1, 17)), 'f' => 'timeservers', 'm' => 'between 1 and 16'],
		['timeservers' => ['bad host'], 'f' => 'timeservers', 'm' => 'Time server 1'], ['timeservers' => ['ntp.example', ''], 'f' => 'timeservers', 'm' => 'Time server 2'],
		['timeservers' => ['ntp.example', 'NTP.example'], 'f' => 'timeservers', 'm' => 'repeats'], ['timeservers' => [5], 'f' => 'timeservers', 'm' => 'Time server 1'],
		['login_message' => '<b>bold</b>', 'f' => 'login_message', 'm' => 'plain text'], ['login_message' => "x\x07y", 'f' => 'login_message', 'm' => 'plain text'],
		['login_message' => str_repeat('m', 4097), 'f' => 'login_message', 'm' => '4096 bytes'], ['login_message' => "\xff", 'f' => 'login_message', 'm' => '4096 bytes'],
		['login_message' => 7, 'f' => 'login_message', 'm' => 'as text'],
		['interfaces_sort' => 'yes', 'f' => 'interfaces_sort', 'm' => 'true or false'], ['login_hide_version' => null, 'f' => 'login_hide_version', 'm' => 'true or false'],
		['dns_allow_override' => 1, 'f' => 'dns_allow_override', 'm' => 'true or false'],
	] as $case) {
		$field = $case['f']; $message = $case['m'];
		unset($case['f'], $case['m']);
		gsRefuses(fn() => $check($case), $field, $message);
	}
	foreach ([['hostname' => str_repeat('a', 63), 'domain' => 'ok.example'], ['hostname' => 'EDGE-1', 'domain' => 'Home.Arpa'],
		['domain' => 'x'], ['timezone' => 'Etc/GMT+5'], ['timezone' => 'America/Argentina/Buenos_Aires'],
		['timeservers' => ['192.0.2.123', '2001:db8::123', 'Pool.NTP.org']], ['timeservers' => array_map(static fn(int $n): string => "ntp$n.example", range(1, 16))],
		['login_message' => str_repeat('m', 4096)], ['login_message' => ''], ['dns_resolution' => 'local'], ['dns_resolution' => '']] as $change) {
		$check($change);
	}
	gs($check(['timeservers' => ['Pool.NTP.org', 'TIME.example.NET']])->timeServers->stored() === 'pool.ntp.org time.example.net',
		'Time servers are stored lower case, space separated.');
	gs($check(['login_message' => "  line one\r\nline two  "])->login->message === "line one\nline two", 'The login message is normalised to LF and trimmed.');
	gs($check(['hostname' => '  edge2 '])->hostname === 'edge2', 'Text fields are trimmed.');
	// 253 byte total name boundary: host + dot + domain.
	$edge = str_repeat('a', 63) . '.' . str_repeat('b', 63) . '.' . str_repeat('c', 63) . '.' . str_repeat('d', 61);
	gs(strlen($edge) === 253, 'Fixture length.');
	$check(['hostname' => 'h', 'domain' => substr($edge, 0, 251)]);
	gsRefuses(fn() => $check(['hostname' => 'hh', 'domain' => substr($edge, 0, 251)]), 'domain');
	// .local only warns.
	gs(GeneralSettingsEditor::warnings($check(['domain' => 'office.local'])) !== [] && GeneralSettingsEditor::warnings($check(['domain' => 'LOCAL'])) !== []
		&& GeneralSettingsEditor::warnings($check(['domain' => 'localnet.example'])) === [] && GeneralSettingsEditor::warnings($settings) === [], 'The .local advice is wrong.');

	// DNS server rows.
	$server = static fn(string $address, ?string $host = null, string $gateway = 'none'): array => ['address' => $address]
		+ ($host === null ? [] : ['hostname' => $host]) + ['gateway' => $gateway];
	$dns = static fn(array ...$rows): array => ['dns_servers' => $rows];
	gs($check($dns())->dnsServers === [], 'An empty server list is allowed.');
	$kept = $check($dns($server(' 2001:0DB8:0:0:0:0:0:53 ', 'DNS.Example.Net')));
	foreach ([
		[$server('dns.example'), 'unicast IPv4 or IPv6'], [$server('300.1.1.1'), 'unicast'], [$server('0.0.0.0'), 'unicast'], [$server('255.255.255.255'), 'unicast'],
		[$server('224.0.0.251'), 'unicast'], [$server('::'), 'unicast'], [$server('ff02::1'), 'unicast'], [$server('fe80::1%em0'), 'unicast'], [$server(''), 'DNS server 1'],
		[$server('192.0.2.53/24'), 'unicast'], [$server('192.0.2.53', 'bad host'), 'host name of DNS server 1'], [$server('192.0.2.53', 'a..b'), 'host name'],
		[$server('192.0.2.53', null, 'NOPE'), 'not a configured gateway'], [$server('203.0.113.9', null, 'WAN_DHCP'), 'not a configured gateway'],
		[$server('2001:db8::5', null, 'WAN2_GW'), 'IPv4 gateway "WAN2_GW" cannot carry 2001:db8::5'],
		[$server('192.0.2.77', null, 'WAN2_GW'), '192.0.2.0/24'], [$server('198.51.100.77', null, 'WAN2_GW'), 'directly connected network 198.51.100.0/24'],
	] as [$row, $message]) {
		gsRefuses(fn() => $check($dns($row)), 'dns_servers', $message);
	}
	gsRefuses(fn() => $check($dns($server('192.0.2.53'), $server('192.0.2.54'), $server('192.0.2.53'))), 'dns_servers', 'DNS server 3 repeats 192.0.2.53');
	gsRefuses(fn() => $check($dns($server('2001:db8::53'), $server('2001:DB8:0::53'))), 'dns_servers', 'DNS server 2 repeats 2001:db8::53');
	gsRefuses(fn() => $check($dns(...array_map(static fn(int $n): array => $server("192.0.2.$n"), range(1, 9)))), 'dns_servers', 'up to 8');
	$check($dns(...array_map(static fn(int $n): array => $server("192.0.2.$n"), range(1, 8))));
	gs($kept->dnsServers == [new DnsServerEntry('2001:db8::53', 'dns.example.net')], 'DNS rows are canonicalised (address, lower-case host name).');
	// A stored gateway name from a 1.2 import stays while unchanged; a new unknown one and a moved one are refused.
	$check($dns($server('2001:db8::53', 'dns.example.net', 'WAN_DHCP')));
	gsRefuses(fn() => $check($dns($server('203.0.113.9', null, 'WAN_DHCP'))), 'dns_servers', 'not a configured gateway');
	// A gateway on a server inside a connected network is refused even when the family matches, a server of the other family is fine without one.
	$check($dns($server('192.0.2.77'), $server('203.0.113.9', null, 'WAN2_GW')));
	$check($dns($server('198.51.100.77', null, 'none')));

	// ---- Save through the service: DOM edit, preservation, alignment -----------------------------------------------------------------------
	$directory = $temp . '/config';
	mkdir($directory, 0700);
	$store = new ConfigurationStore($directory);
	$store->initialize();
	$store->save($xml);
	$sections = static function (DOMDocument $doc): array {
		$result = [];
		foreach ($doc->documentElement->childNodes as $node) {
			if ($node instanceof DOMElement && $node->tagName !== 'system') $result[$node->tagName] = $doc->saveXML($node);
		}
		return $result;
	};
	$authorize = static fn(DOMDocument $doc): object => (object)['username' => 'admin'];
	$service = new GeneralSetupService($store, $editor);
	$otherBefore = $sections($store->document());
	$first = $store->document();
	$systemBefore = $first->saveXML((new DOMXPath($first))->query('/freesense/system')->item(0));
	$change = $valid;
	$change['hostname'] = 'edge2';
	$change['domain'] = 'office.local';
	$change['dns_servers'] = [$server('203.0.113.9', null, 'WAN2_GW'), $server('2001:db8::53', 'dns.example.net', 'WAN_DHCP')];
	$change['dns_resolution'] = '';
	$change['dns_allow_override'] = false;
	$change['timezone'] = 'Etc/GMT+5';
	$change['timeservers'] = ['Time.Example.Net'];
	$change['interfaces_sort'] = false;
	$change['row_order_dragging'] = true;
	$change['login_message'] = '';
	$receipt = $service->save($settings->revision(), $change, $authorize);
	$after = GeneralSettings::fromDocument($store->document());
	gs($receipt['revision'] === $after->revision() && $receipt['changes'] === ['identity', 'dns', 'timezone', 'timeservers', 'language', 'gui', 'login'],
		'The receipt must name the changed parts: ' . json_encode($receipt['changes']));
	gs(count($receipt['warnings']) === 2 && str_contains($receipt['warnings'][0], '.local') && str_contains($receipt['warnings'][1], 'certificate'), 'Warnings missing.');
	gs(isset($receipt['browserTitle']['host']) && $receipt['browserTitle']['host'] === 'edge2.office.local', 'The title must carry the new host name.');
	gs($sections($store->document()) === $otherBefore, 'Saving General Setup changed another section.');
	$doc = $store->document();
	$path = new DOMXPath($doc);
	gs($after->dnsServers == [new DnsServerEntry('203.0.113.9', null, 'WAN2_GW'), new DnsServerEntry('2001:db8::53', 'dns.example.net', 'WAN_DHCP')]
		&& $path->evaluate('count(/freesense/system/dnsserver)') === 2.0 && $path->evaluate('string(/freesense/system/dns1gw)') === 'WAN2_GW'
		&& $path->evaluate('string(/freesense/system/dns2gw)') === 'WAN_DHCP' && $path->evaluate('string(/freesense/system/dns2host)') === 'dns.example.net'
		&& $path->evaluate('count(/freesense/system/dns1host)') === 0.0, 'DNS gateways and host names must stay paired by position.');
	gs($path->evaluate('count(/freesense/system/dns3gw | /freesense/system/dns4gw | /freesense/system/dns3host)') === 0.0, 'Orphan gateway elements must be removed.');
	gs($path->evaluate('count(/freesense/system/dnsallowoverride | /freesense/system/dnslocalhost | /freesense/system/login_message)') === 0.0
		&& $path->evaluate('count(/freesense/system/webgui/interfacessort)') === 0.0 && $path->evaluate('count(/freesense/system/webgui/roworderdragging)') === 1.0
		&& $path->evaluate('string(/freesense/system/timeservers)') === 'time.example.net' && $path->evaluate('string(/freesense/system/timezone)') === 'Etc/GMT+5'
		&& $path->evaluate('string(/freesense/system/language)') === 'en_US', 'Scalar elements and flags were written wrongly.');
	foreach (['/freesense/system/group/name' => 'admins', '/freesense/system/user/name' => 'admin', '/freesense/system/serialspeed' => '115200',
		'/freesense/system/primaryconsole' => 'video', '/freesense/system/webgui/logincss' => '1e3f75;', '/freesense/system/webgui/protocol' => 'https',
		'/freesense/system/optimization' => 'normal'] as $query => $text) {
		gs($path->evaluate("string($query)") === $text, "Unmanaged $query was not preserved.");
	}
	gs($path->evaluate('count(/freesense/system/webgui/webguileftcolumnhyper | /freesense/system/webgui/quietlogin | /freesense/system/webgui/requirestatefilter)') === 3.0,
		'Unmanaged and untouched webgui flags must survive.');
	$systemAfter = $doc->saveXML($path->query('/freesense/system')->item(0));
	gs($systemAfter !== $systemBefore, 'The system section must have changed.');
	// A second identical save is a no-op: no change list and the document is byte-identical.
	$stored = $store->read();
	$again = $service->save($receipt['revision'], $change, $authorize);
	gs($again['changes'] === [] && $store->read() === $stored && $again['revision'] === $receipt['revision'], 'An unchanged save must not write.');
	// Dropping the first server moves the second server's gateway and host name to position 1.
	$dropFirst = $service->save($receipt['revision'], ['dns_servers' => [$server('2001:db8::53', 'dns.example.net', 'WAN_DHCP')]] + $change, $authorize);
	$path = new DOMXPath($store->document());
	gs($path->evaluate('string(/freesense/system/dns1gw)') === 'WAN_DHCP' && $path->evaluate('string(/freesense/system/dns1host)') === 'dns.example.net'
		&& $path->evaluate('count(/freesense/system/dns2gw | /freesense/system/dns2host)') === 0.0 && $path->evaluate('count(/freesense/system/dnsserver)') === 1.0
		&& $dropFirst['changes'] === ['dns'], 'Removing a row must keep gateways aligned to the kept servers.');
	// No servers at all removes the whole group.
	$service->save($dropFirst['revision'], ['dns_servers' => []] + $change, $authorize);
	gs(
		(new DOMXPath($store->document()))
		->evaluate('count(/freesense/system/dnsserver | /freesense/system/dns1gw | /freesense/system/dns1host)') === 0.0,
		'An empty list must remove the group.');
	// Re-adding places the group again, once.
	$service->save(GeneralSettings::fromDocument($store->document())->revision(), ['dns_servers' => [$server('192.0.2.53')]] + $change, $authorize);
	gs((new DOMXPath($store->document()))->evaluate('count(/freesense/system/dnsserver)') === 1.0 && $sections($store->document()) === $otherBefore, 'Re-adding a server failed.');

	// Refusals write nothing.
	$snapshot = $store->read();
	$current = GeneralSettings::fromDocument($store->document())->revision();
	foreach ([static fn() => $service->save(str_repeat('0', 64), $change, $authorize), static fn() => $service->save($current, ['hostname' => ''] + $change, $authorize),
		static fn() => $service->save($current, $change, static fn() => throw new FormError(403, 'forbidden', 'No.'))] as $attempt) {
		try {
			$attempt();
			throw new RuntimeException('A refused save was accepted.');
		} catch (DomainException | InvalidField | FormError) {
		}
		gs($store->read() === $snapshot, 'A refused save changed the configuration.');
	}
	$newSystem = ConfigurationDocument::parse('<freesense format="2.0"><interfaces/></freesense>');
	(new FreeSense\System\GeneralSettingsWriter())->write($newSystem, $settings);
	gs(GeneralSettings::fromDocument($newSystem)->revision() === $settings->revision(), 'Writing into a document without a system section failed.');
	$twice = ConfigurationDocument::parse('<freesense format="2.0"><system/><system/></freesense>');
	try { (new FreeSense\System\GeneralSettingsWriter())->write($twice, $settings); throw new RuntimeException('Two system sections were accepted.');
		} catch (InvalidArgumentException) {}

	// ---- Pure text -------------------------------------------------------------------------------------------------------------------
	$names = new NameResolution();
	$one = $settings;
	gs($names->resolvConf($one, true, ['198.51.100.53'], ['wan.example', 'wan.example', 'branch.example'], true)
		=== "nameserver 198.51.100.53\nnameserver 192.0.2.53\nnameserver 2001:db8::53\nnameserver 203.0.113.9\nsearch wan.example branch.example\noptions edns0\n",
		'resolv.conf (remote only, override on) is wrong.');
	$local = $check(['dns_resolution' => '', 'dns_allow_override' => false]);
	gs($names->resolvConf($local, true) === "nameserver 127.0.0.1\nnameserver ::1\nnameserver 192.0.2.53\nnameserver 2001:db8::53\nnameserver 203.0.113.9\nsearch lab.example\n"
		&& $names->resolvConf($local, false) === "nameserver 192.0.2.53\nnameserver 2001:db8::53\nnameserver 203.0.113.9\nsearch lab.example\n", 'resolv.conf (local first) is wrong.');
	$only = $check(['dns_resolution' => 'local', 'dns_allow_override' => true]);
	gs($names->resolvConf($only, true, ['198.51.100.53']) === "nameserver 127.0.0.1\nnameserver ::1\nsearch lab.example\n"
		&& $names->resolvConf($only, false, ['198.51.100.53']) === "search lab.example\n", 'resolv.conf (local only) must ignore remote servers.');
	gs($names->resolvConf($check(['dns_servers' => [], 'dns_allow_override' => false, 'dns_resolution' => 'remote']),
		true) === "search lab.example\n", 'No servers still search the domain.');
	gs($names->hosts($settings, ['192.0.2.1']) === "127.0.0.1\tlocalhost localhost.lab.example\n::1\tlocalhost localhost.lab.example\n192.0.2.1\tedge1.lab.example edge1\n"
		&& $names->hosts($settings, []) === "127.0.0.1\tlocalhost localhost.lab.example\n::1\tlocalhost localhost.lab.example\n", 'hosts text is wrong.');
	gs(NameResolution::RESOLVCONF === "resolv_conf=\"/dev/null\"\n", 'resolvconf.conf text.');
	$ntp = TimeServers::validated(['pool.ntp.org', '2.pool.ntp.org', 'time.example.net', '192.0.2.5'])->render();
	gs(str_contains($ntp, "pool pool.ntp.org iburst\npool 2.pool.ntp.org iburst\nserver time.example.net iburst\nserver 192.0.2.5 iburst\n")
		&& str_contains($ntp, 'driftfile /var/db/ntpd.drift') && TimeServers::fromStored("  A.Example   b.example  A.example ")->hosts === ['a.example', 'b.example'], 'ntpd.conf text.');

	// ---- Apply: exact argument vectors through an injected runner ---------------------------------------------------------------------
	$calls = [];
	$answers = [];
	$runner = static function (array $argv, ?int $max = null, ?array $env = null) use (&$calls, &$answers, $change): CommandOutput {
		$calls[] = $argv;
		foreach ($answers as $prefix => $reply) {
			if (array_slice($argv, 0, count(explode(' ', $prefix))) === explode(' ', $prefix)) return $reply instanceof Closure ? $reply($argv) : $reply;
		}
		return new CommandOutput(0, '');
	};
	$root = $temp . '/root';
	mkdir($root . '/var/etc', 0700, true);
	file_put_contents($root . '/var/etc/nameserver_em0', "198.51.100.53\nnot-an-address\n224.0.0.1\n");
	file_put_contents($root . '/var/etc/searchdomain_em0', "wan.example\nbad domain\n");
	$apply = new GeneralApply($runner, $root);
	$target = GeneralSettings::fromDocument(ConfigurationDocument::parse($xml));
	$withRoutes = $editor->validated(['dns_servers' => [$server('203.0.113.9', null, 'WAN2_GW'), $server('2001:db8::53', 'dns.example.net', 'WAN_DHCP')], 'language' => 'en_US',
		'timezone' => 'Europe/Berlin'] + $valid, $target, $gateways);
	// ntpd is not running at first; the NTP service starts it (1.2 always (re)started ntpd) and reads the state back.
	$ntpdRunning = false;
	$ntpd = static function (array $argv) use (&$ntpdRunning): CommandOutput {
		if (in_array($argv[2], ['onestart', 'onerestart'], true)) $ntpdRunning = true;
		return new CommandOutput($argv[2] === 'onestatus' && !$ntpdRunning ? 1 : 0, '');
	};
	$answers = ['/bin/hostname' => new CommandOutput(0, "edge1.lab.example\n"), '/usr/sbin/service ntpd' => $ntpd];
	$steps = $apply->apply($document, $withRoutes, $gateways);
	gs(array_map(static fn(ApplyStep $s): array => [$s->step, $s->ok], $steps) === [['hostname', true], ['hosts', true], ['resolver', true],
		['routes', true], ['timezone', true], ['ntp', true]],
		'Every step must succeed: ' . json_encode(array_map(static fn(ApplyStep $s): array => $s->record(), $steps)));
	gs($calls === [['/bin/hostname', 'edge1.lab.example'], ['/usr/sbin/service', 'hostid', 'start'], ['/bin/hostname'],
		['/sbin/route', '-q', 'add', '-host', '203.0.113.9', '198.51.100.9'], ['/usr/sbin/tzsetup', '-r'], ['/usr/sbin/service', 'ntpd', 'onestatus'],
			['/usr/sbin/service', 'ntpd', 'onestart'],
		['/usr/sbin/service', 'ntpd', 'onestatus']], 'Apply argument vectors: ' . json_encode($calls));
	gs(file_get_contents("$root/etc/hosts") === "127.0.0.1\tlocalhost localhost.lab.example\n::1\tlocalhost localhost.lab.example\n192.0.2.1\tedge1.lab.example edge1\n"
		&& file_get_contents("$root/etc/resolv.conf") === "nameserver 198.51.100.53\nnameserver 203.0.113.9\nnameserver 2001:db8::53\nsearch wan.example\noptions edns0\n"
		&& file_get_contents("$root/etc/resolvconf.conf") === NameResolution::RESOLVCONF && file_get_contents("$root/var/db/zoneinfo") === "Europe/Berlin\n"
		&& str_contains((string)file_get_contents("$root/var/etc/ntpd.conf"), "# Upstream Servers\n" . implode('', array_map(static fn(string $host): string =>
			(str_ends_with($host, 'pool.ntp.org') ? 'pool ' : 'server ') . "$host iburst maxpoll 9\n", $withRoutes->timeServers->hosts)))
		&& str_contains((string)file_get_contents("$root/etc/rc.conf.d/ntpd"), 'ntpd_config="/var/etc/ntpd.conf"')
		&& json_decode((string)file_get_contents($root . GeneralApply::ROUTE_RECEIPT), true) === [['address' => '203.0.113.9', 'gateway' => '198.51.100.9']],
		'Files written by apply are wrong.');
	gs(substr(sprintf('%o', fileperms("$root/etc/hosts")), -3) === '644' || DIRECTORY_SEPARATOR === '\\', 'Resolver files must be world readable.');
	gs(substr(sprintf('%o', fileperms($root . GeneralApply::ROUTE_RECEIPT)), -3) === '600' || DIRECTORY_SEPARATOR === '\\', 'The route receipt is private.');
	// The same apply again deletes the owned route first, then installs it (a changed gateway never keeps its old path); a running ntpd restarts.
	$calls = [];
	$answers = ['/bin/hostname' => new CommandOutput(0, "edge1.lab.example\n")];
	$apply->apply($document, $withRoutes, $gateways);
	$calls = array_slice($calls, 0, -1); // the restart is read back with a final onestatus
	gs(array_slice($calls, 3, 2) === [['/sbin/route', '-q', 'delete', '-host', '203.0.113.9', '198.51.100.9'], ['/sbin/route', '-q', 'add', '-host', '203.0.113.9', '198.51.100.9']]
		&& array_slice($calls, -2) === [['/usr/sbin/service', 'ntpd', 'onestatus'], ['/usr/sbin/service', 'ntpd', 'onerestart']], 'Re-apply argv: ' . json_encode($calls));
	// Dropping the gateway removes the owned route and empties the receipt. IPv6 and an add that must become a change.
	$noGateway = $editor->validated(['dns_servers' => [$server('203.0.113.9')], 'language' => 'en_US'] + $valid, $target, $gateways);
	$calls = [];
	$apply->apply($document, $noGateway, $gateways);
	gs(array_slice($calls, 3, 1) === [['/sbin/route', '-q', 'delete', '-host', '203.0.113.9', '198.51.100.9']] && !in_array('add', array_column($calls, 2), true)
		&& json_decode((string)file_get_contents($root . GeneralApply::ROUTE_RECEIPT), true) === [], 'Removing the gateway must delete the owned route only.');
	$v6 = new DnsGatewayCatalog(['G6' => ['address' => 'fe80::1', 'family' => 6, 'role' => 'wan', 'device' => 'em0'],
		'G4' => ['address' => '198.51.100.9', 'family' => 4, 'role' => 'wan', 'device' => 'em0']]);
	$withV6 = new GeneralSettings('edge1', 'lab.example', [new DnsServerEntry('2001:db8::53', null, 'G6')], false, '', 'Etc/UTC', TimeServers::fromStored(null), 'en_US',
		new FreeSense\System\GuiDefaults(), new LoginPage());
	$calls = [];
	$answers = ['/sbin/route -q add' => new CommandOutput(1, ''), '/bin/hostname' => new CommandOutput(0, "edge1.lab.example\n")];
	$steps = (new GeneralApply($runner, $root))->apply($document, $withV6, $v6);
	gs(in_array(['/sbin/route', '-q', 'add', '-host', '-inet6', '2001:db8::53', 'fe80::1%em0'], $calls, true)
		&& in_array(['/sbin/route', '-q', 'change', '-host', '-inet6', '2001:db8::53', 'fe80::1%em0'], $calls, true) && $steps[3]->ok,
			'IPv6 routes use -inet6, a scope and add-then-change.');
	// A route that cannot be installed fails that step only.
	$calls = [];
	$answers = ['/sbin/route -q add' => new CommandOutput(1, ''), '/sbin/route -q change' => new CommandOutput(1, ''), '/bin/hostname' => new CommandOutput(0, "edge1.lab.example\n")];
	$steps = (new GeneralApply($runner, $root))->apply($document, $withRoutes, $gateways);
	gs(array_map(static fn(ApplyStep $s): bool => $s->ok, $steps) === [true, true, true, false, true, true]
		&& $steps[3]->detail === 'A DNS server route could not be installed.', 'A route failure must fail only the routes step.');
	// Read-back failures and command failures.
	$cases = [
		[['/bin/hostname' => new CommandOutput(0, "other.example\n")], 'hostname', 'differs from the saved one'],
		[['/bin/hostname' => new CommandOutput(0, "edge1.lab.example\n"), '/usr/sbin/service hostid' => new CommandOutput(1, '')], 'hostname', 'host ID service'],
		[['/bin/hostname' => new CommandOutput(0, "edge1.lab.example\n"), '/usr/sbin/tzsetup' => new CommandOutput(1, 'secret diagnostic /etc')], 'timezone', 'could not be applied'],
		[['/bin/hostname' => new CommandOutput(0, "edge1.lab.example\n"), '/usr/sbin/service ntpd' => new CommandOutput(1, '')], 'ntp', 'could not be started'],
	];
	foreach ($cases as [$scripted, $step, $message]) {
		$calls = [];
		$answers = $scripted;
		if ($step === 'ntp') {
			$answers = ['/usr/sbin/service ntpd onestatus' => new CommandOutput(0, ''), '/usr/sbin/service ntpd onerestart' => new CommandOutput(1, '')] + $scripted;
		}
		$steps = (new GeneralApply($runner, $root))->apply($document, $withRoutes, $gateways);
		$failed = array_values(array_filter($steps, static fn(ApplyStep $s): bool => !$s->ok));
		gs(count($failed) === 1 && $failed[0]->step === $step && str_contains($failed[0]->detail, $message) && !str_contains($failed[0]->detail, 'secret'),
			"Step $step must fail alone and say so plainly: " . json_encode(array_map(static fn(ApplyStep $s): array => $s->record(), $steps)));
	}
	// A file that cannot be written fails its step without an exception. The command runner is never asked to launch with a shell.
	$blocked = $temp . '/blocked';
	file_put_contents($blocked, 'file where a directory belongs');
	$answers = ['/bin/hostname' => new CommandOutput(0, "edge1.lab.example\n")];
	$steps = (new GeneralApply($runner, $blocked))->apply($document, $withRoutes, $gateways);
	gs(!$steps[1]->ok && !$steps[2]->ok && !$steps[4]->ok && $steps[0]->ok, 'A write failure must fail its steps only.');
	foreach ($calls as $argv) gs(array_is_list($argv) && array_all($argv, static fn($part): bool => is_string($part))
		&& str_starts_with($argv[0], '/'), 'Commands are fixed absolute executables with argument vectors.');
	// The service apply reads the saved settings under the lock and refuses a stale or unauthorised request before running anything.
	$calls = [];
	$answers = ['/bin/hostname' => new CommandOutput(0, "edge2.office.local\n")];
	$live = new GeneralSetupService($store, $editor, new GeneralApply($runner, $temp . '/root2'));
	$revision = GeneralSettings::fromDocument($store->document())->revision();
	foreach ([static fn() => $live->apply(str_repeat('1', 64), $authorize),
		static fn() => $live->apply($revision, static fn() => throw new FormError(403, 'forbidden', 'No.'))] as $attempt) {
		try { $attempt(); throw new RuntimeException('A refused apply ran.'); } catch (DomainException | FormError) {}
	}
	gs($calls === [], 'A refused apply must not run any command.');
	$result = $live->apply($revision, $authorize);
	gs($result['ok'] === true && count($result['steps']) === 6 && $result['revision'] === $revision && $calls !== [], 'The service apply result is wrong.');

	// ---- Command, schema, permission and grant ----------------------------------------------------------------------------------------
	$schemaDocument = ConfigurationDocument::parse($xml);
	$save = GeneralSetupForm::Save;
	$schema = $save->schema($schemaDocument);
	$names = array_keys($schema['fields']);
	gs($names === ['revision', 'hostname', 'domain', 'dns_servers', 'dns_allow_override', 'dns_resolution', 'timezone', 'timeservers', 'language', 'interfaces_sort',
		'require_state_filter', 'require_firewall_interface', 'row_order_dragging', 'login_show_host', 'login_hide_version', 'login_message'], 'Field order: ' . json_encode($names));
	foreach ($schema['fields'] as $name => $field) {
		gs(($field['required'] ?? null) === true, "$name must declare required.");
		if ($field['type'] !== 'revision') ScalarInput::validateDescriptor($field);
	}
	gs(isset($schema['choiceLabels']['gateway']['WAN2_GW']) && $schema['choiceLabels']['gateway']['none'] === 'none'
		&& $schema['choiceLabels']['timezone']['Etc/GMT+5'] === 'Etc/GMT+5 (5 hours BEHIND GMT)' && ($schema['choiceLabels']['language']['en_US'] ?? '') === 'English' && ($schema['choiceLabels']['language']['de_DE'] ?? '') === 'Deutsch'
		&& in_array('Etc/UTC', $schema['fields']['timezone']['choices'], true) && $schema['maxRequestBytes'] === FormInput::limits($schema)[0],
			'Schema choice labels or limits are wrong.');
	gs(!isset($save->schema()['choiceLabels']['gateway']['WAN2_GW']) && $save->path() === '/api/v1/system/general'
		&& GeneralSetupForm::Apply->path() === '/api/v1/system/general/apply'
		&& array_keys(GeneralSetupForm::Apply->schema()['fields']) === ['revision']
			&& GeneralSetupForm::from('applyGeneralSetup') === GeneralSetupForm::Apply, 'Paths or the apply schema are wrong.');
	$commands = ManagementRouter::systemCommands();
	gs(($commands['saveGeneralSetup'] ?? null) === GeneralSetupForm::Save && ($commands['applyGeneralSetup'] ?? null) === GeneralSetupForm::Apply, 'The commands are not registered.');
	$page = array_values(array_filter(CorePages::definitions(), static fn($d): bool => $d->id === 'general-setup'))[0] ?? null;
	gs($page !== null && $page->path === '/system/general' && $page->title === 'General Setup' && $page->menuSection === 'System' && $page->menuParent === null
		&& $page->readGrant === ApiPermission::GeneralSetup && $page->editorGrant === null && $page->forms === GeneralSetupForm::class, 'The catalogue entry is wrong.');
	// Grants: the pinned page grant, write needs the write scope, read-only credentials and users cannot write.
	$grant = ['page-system-generalsetup'];
	$perm = ApiPermission::EditGeneralSetup;
	gs(ApiPermission::GeneralSetup->permits($grant, ['system.settings:read']) && ApiPermission::GeneralSetup->permits($grant, [])
		&& $perm->permits($grant, ['system.settings:write']) && $perm->permits($grant, []) && !$perm->permits($grant, ['system.settings:read'])
		&& !$perm->permits($grant, ['dashboard:write']) && !$perm->permits($grant, [], true) && !$perm->permits([...$grant, 'user-config-readonly'], [])
		&& !$perm->permits(['page-system-advanced-admin'], []) && !ApiPermission::GeneralSetup->permits(['page-system-advanced-admin'], [])
		&& !$perm->permits(['page-firewall-rules'], ['system.settings:write']) && $perm->permits(['api-system-settings-write'], [])
		&& ApiPermission::GeneralSetup->scopeArea() === 'system.settings' && $perm->scopeArea() === 'system.settings', 'The General Setup grants are wrong.');
	gs($save->permission() === $perm && GeneralSetupForm::Apply->permission() === $perm, 'Both commands need the write permission.');

	// Wire level: typed input, then the command. Invalid input never reaches the domain.
	$body = $settings->record() + ['revision' => $settings->revision()];
	$body['language'] = 'de_DE';
	$read = static fn(array $payload) => FormInput::read(['CONTENT_TYPE' => 'application/json'], $save->schema($schemaDocument), json_encode($payload, JSON_THROW_ON_ERROR));
	$rejects = static function (array $payload, int $status, string $field) use ($read): void {
		try { $read($payload); } catch (FormError $error) {
			gs($error->status === $status && ($field === '' || isset($error->fields[$field])), "Wire refusal {$error->status} " . json_encode($error->fields));
			return;
		}
		throw new RuntimeException("The request was accepted: $field.");
	};
	$typed = $read($body);
	gs($typed['dns_servers'][1] === ['address' => '2001:db8::53', 'hostname' => 'dns.example.net', 'gateway' => 'WAN_DHCP'], 'The wire form keeps rows as records.');
	foreach ([['hostname' => 'a.b'], ['hostname' => ''], ['domain' => 'x.'], ['dns_servers' => 'one'], ['dns_servers' => [['address' => 'x', 'gateway' => 'none']]],
		['dns_servers' => [['address' => '192.0.2.1']]], ['dns_servers' => [['address' => '192.0.2.1', 'gateway' => 'none', 'extra' => 1]]],
		['dns_servers' => array_fill(0, 9, ['address' => '192.0.2.1', 'gateway' => 'none'])], ['dns_resolution' => 'x'], ['timezone' => 'Mars/Base'], ['language' => 'fr_FR'],
		['timeservers' => []], ['timeservers' => ['a b']], ['timeservers' => ['x.example', 'x.example']], ['interfaces_sort' => 'true'], ['login_message' => str_repeat('x', 4097)],
	] as $bad) {
		$field = array_key_first($bad);
		$rejects($bad + $body, 422, $field);
	}
	$missing = $body;
	unset($missing['domain']);
	$rejects($missing, 422, 'domain');
	$rejects($body + ['logincss' => '000000'], 422, '');
	$rejects(['revision' => 'stale'] + $body, 422, 'revision');
	$directory2 = $temp . '/config2';
	mkdir($directory2, 0700);
	$store2 = new ConfigurationStore($directory2);
	$store2->initialize();
	$store2->save($xml);
	$run = static fn(GeneralSetupForm $form, array $payload, ?Closure $who = null): array => $form
		->execute($store2, FormInput::read(['CONTENT_TYPE' => 'application/json'], $form->schema(), json_encode($payload, JSON_THROW_ON_ERROR)), $who
		?? $authorize);
	$before = $store2->read();
	foreach ([[403, static fn() => throw new FormError(403, 'forbidden', 'Access changed. Sign in again.'), ['revision' => $settings->revision()]],
		[409, null, ['revision' => str_repeat('0', 64)]]] as [$status, $who, $payload]) {
		foreach ([[GeneralSetupForm::Save, $payload + $body], [GeneralSetupForm::Apply, $payload]] as [$form, $request]) {
			try { $run($form, $request, $who); throw new RuntimeException('A refused command ran.'); }
			catch (FormError $error) { gs($error->status === $status, "Refusal status {$error->status} instead of $status."); }
			gs($store2->read() === $before, 'A refused command changed the configuration.');
		}
	}
	try {
		$run(GeneralSetupForm::Save, ['domain' => 'bad.', 'dns_servers' => [['address' => '192.0.2.99', 'gateway' => 'NOPE']]] + $body);
	} catch (FormError $error) {
		gs($error->status === 422 && isset($error->fields['domain']), 'A schema refusal must name the field.');
	}
	try {
		$run(GeneralSetupForm::Save, ['dns_servers' => [['address' => '192.0.2.99', 'gateway' => 'NOPE']], 'language' => 'en_US'] + $body);
		throw new RuntimeException('An unknown gateway was accepted.');
	} catch (FormError $error) {
		gs($error->status === 422 && isset($error->fields['dns_servers']) && str_contains($error->fields['dns_servers'], 'not a configured gateway')
			&& $store2->read() === $before, 'A domain refusal must come back at its field and write nothing.');
	}
	$ok = $run(GeneralSetupForm::Save, ['language' => 'en_US', 'dns_servers' => [['address' => '203.0.113.99', 'gateway' => 'WAN2_GW']]] + $body);
	gs(GeneralSettings::fromDocument($store2->document())->dnsServers == [new DnsServerEntry('203.0.113.99', null, 'WAN2_GW')]
		&& $ok['changes'] === ['dns', 'language'], 'The command did not save.');

	// ---- Router: route, authorisation order, session flag ------------------------------------------------------------------------------
	$secret = str_repeat('G', 43);
	$users = ['viewer' => ['page-system-generalsetup'], 'plain' => [], 'wrong' => ['page-system-advanced-admin'], 'frozen' => ['page-system-generalsetup', 'user-config-readonly']];
	$config = '<freesense format="2.0"><system>' . '<hostname>edge1</hostname><domain>lab.example</domain>';
	$tokens = '';
	$n = 0;
	foreach ($users as $name => $grants) {
		$config .= "<user><name>$name</name><scope>user</scope><uid>" . (2000 + $n) . '</uid><priv>page-system-restapi-keys</priv>'
			. implode('', array_map(static fn(string $g): string => "<priv>$g</priv>", $grants)) . '</user>';
		$tokens .= '<apitoken><username>' . $name . '</username><id>' . sprintf('%012x', ++$n) . '</id><scopes></scopes><hash>' . hash('sha256', $secret) . '</hash></apitoken>';
	}
	$config .= '</system><restapi><enable/>' . $tokens . '</restapi></freesense>';
	$directory3 = $temp . '/config3';
	mkdir($directory3, 0700);
	$store3 = new ConfigurationStore($directory3);
	$store3->initialize();
	$store3->save($config);
	$router = new ManagementRouter(dirname(__DIR__) . '/src/usr/local', $directory3, '', '', 0);
	$call = static function (string $method, string $uri, ?string $user = null, array $extra = []) use ($router, $users, $secret): array {
		$server = ['HTTP_HOST' => '127.0.0.1', 'REMOTE_ADDR' => '127.0.0.1', 'SERVER_PORT' => 80, 'REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri] + $extra;
		if ($user !== null) $server['HTTP_AUTHORIZATION'] = 'Bearer fsk_' . sprintf('%012x', array_search($user, array_keys($users), true) + 1) . '_' . $secret;
		try {
			return $router->dispatch($server)->packet();
		} catch (FormError $error) {
			// The front controller turns this into the public envelope.
			return $error->response()->packet();
		}
	};
	$put = ['HTTP_ORIGIN' => 'http://127.0.0.1', 'CONTENT_TYPE' => 'application/json', 'CONTENT_LENGTH' => '2'];
	gs($call('GET', '/system/general')['status'] === 200 && $call('GET', '/assets/system/general-setup.js')['status'] === 200, 'The shell and module are public.');
	gs($call('GET', '/api/v1/system/general')['status'] === 401, 'An unauthenticated read must answer 401.');
	foreach (['plain', 'wrong', 'frozen'] as $user) {
		$denied = $call('GET', '/api/v1/system/general', $user);
		gs($user === 'frozen' ? $denied['status'] === 200 : $denied['status'] === 403 && !isset($denied['body']['data']), "$user read access is wrong.");
		foreach (['saveGeneralSetup' => '/api/v1/system/general', 'applyGeneralSetup' => '/api/v1/system/general/apply'] as $command => $uri) {
			$refused = $call('PUT', $uri, $user, $put + ['HTTP_X_FREESENSE_COMMAND' => $command]);
			gs($refused['status'] === 403, "$user must not run $command.");
		}
	}
	$data = $call('GET', '/api/v1/system/general', 'viewer');
	gs($data['status'] === 200 && $data['body']['data']['hostname'] === 'edge1' && $data['body']['data']['timezone'] === 'Etc/UTC'
		&& $data['body']['data']['warnings'] === [] && preg_match('/\A[0-9a-f]{64}\z/', $data['body']['data']['revision']) === 1, 'The page read is wrong.');
	gs($call('GET', '/api/v1/system/general?x=1', 'viewer')['status'] === 400, 'The page read refuses a query.');
	$allow = $call('POST', '/api/v1/system/general', 'viewer');
	gs($allow['status'] === 405 && ($allow['headers']['Allow'] ?? '') === 'GET, PUT', 'The data path advertises GET and PUT.');
	// The pinned page grant covers both reading and saving. The command header and a body are still required.
	gs($call('PUT', '/api/v1/system/general', 'viewer', $put)['status'] === 400, 'A write without the command header must answer 400.');
	$edit = $call('PUT', '/api/v1/system/general', 'viewer', $put + ['HTTP_X_FREESENSE_COMMAND' => 'saveGeneralSetup']);
	gs(in_array($edit['status'], [400, 422], true), 'The write path must refuse a missing body: ' . $edit['status']);
	gs($call('PUT', '/api/v1/system/general', 'viewer', $put + ['HTTP_X_FREESENSE_COMMAND' => 'applyGeneralSetup'])['status'] === 400, 'A wrong command header must answer 400.');
	$readonly = $call('PUT', '/api/v1/system/general', 'frozen', $put + ['HTTP_X_FREESENSE_COMMAND' => 'saveGeneralSetup']);
	gs($readonly['status'] === 403, 'A read-only user must not write.');
	$session = $call('GET', '/api/v1/session', 'viewer')['body']['data'];
	gs(($session['permissions']['generalSetup'] ?? false) === true && array_column($session['pages'] ?? [], null, 'id')['general-setup']['path'] === '/system/general'
		&& array_column($session['pages'], null, 'id')['general-setup']['menuSection'] === 'System', 'The session must offer the page to a holder of the grant.');
	$plainSession = $call('GET', '/api/v1/session', 'plain')['body']['data'];
	gs(!isset($plainSession['permissions']['generalSetup']) && !array_key_exists('general-setup',
		array_column($plainSession['pages'] ?? [], null, 'id')), 'The session must not offer the page without the grant.');
	$registry = (array)($call('GET', '/api/v1/forms', 'viewer')['body']['data']['operations'] ?? []);
	gs(($registry['saveGeneralSetup']['path'] ?? '') === '/api/v1/system/general' && ($registry['applyGeneralSetup']['path'] ?? '') === '/api/v1/system/general/apply'
		&& isset($registry['saveGeneralSetup']['choiceLabels']['gateway']) && isset($registry['saveGeneralSetup']['fields']['dns_servers']),
			'The form registry must publish both commands for the grant holder.');
	$registryPlain = (array)($call('GET', '/api/v1/forms', 'plain')['body']['data']['operations'] ?? []);
	gs(!isset($registryPlain['saveGeneralSetup']) && !isset($registryPlain['applyGeneralSetup']), 'The registry must not publish the commands without the grant.');

	echo "General Setup: read model, validation, writer, apply argv, commands and routes checked.\n";
} finally {
	gsRemove($temp);
}
