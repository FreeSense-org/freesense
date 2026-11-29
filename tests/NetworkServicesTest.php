<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Automatic\ServicePermits;
use FreeSense\Http\IgmpProxy\IgmpProxyForm;
use FreeSense\Http\Snmp\SnmpForm;
use FreeSense\Http\Upnp\UpnpForm;
use FreeSense\System\CommandOutput;
use FreeSense\System\Igmpproxy\IgmpProxyEditor;
use FreeSense\System\Igmpproxy\IgmpProxyService;
use FreeSense\System\Snmp\SnmpService;
use FreeSense\System\Snmp\SnmpSettings;
use FreeSense\System\Snmp\SnmpSettingsEditor;
use FreeSense\System\Upnp\UpnpService;
use FreeSense\System\Upnp\UpnpSettings;
use FreeSense\System\Upnp\UpnpSettingsEditor;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function netCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

function netRefused(callable $run, string $field): void {
	try {
		$run();
	} catch (InvalidField $error) {
		netCheck($error->field === $field, "Wrong refusal: {$error->field} {$error->getMessage()}");
		return;
	}
	throw new RuntimeException("Expected a refusal of $field.");
}

$root = sys_get_temp_dir() . '/fs-netservices-' . bin2hex(random_bytes(6));
mkdir($root . '/etc', 0700, true);
mkdir($root . '/var/run', 0700, true);
mkdir($root . '/var/etc', 0700, true);
file_put_contents($root . '/etc/version', "2.0.0\n");

$factory = (string)file_get_contents(__DIR__ . '/fixtures/legacy-1.2/firewall-config.xml');
$base = ConfigurationImporter12::analyse($factory)['xml'];
$parse = static fn(string $xml = ''): DOMDocument => ConfigurationDocument::parse($xml === '' ? $base : $xml);

// ---- Nothing configured: no permits, nothing runs ---------------------------------------------------------------------------
$doc = $parse();
netCheck(ServicePermits::fromDocument($doc) === null, 'Off by default: no permits.');
netCheck(!UpnpSettings::fromDocument($doc)->enabled && !SnmpSettings::fromDocument($doc)->enabled, 'Services are off by default.');
netCheck(SnmpSettings::fromDocument($doc)->bind === ['lan'], 'A new SNMP agent offers LAN, not every interface.');
$plain = SavedCandidate::fromDocument($doc);
netCheck(!str_contains($plain->text, 'miniupnpd') && !str_contains($plain->text, 'igmp') && !isset($plain->input()['services']), 'No policy change.');

// ---- UPnP -------------------------------------------------------------------------------------------------------------------
$values = ['enable' => true, 'enable_upnp' => true, 'enable_natpmp' => true, 'ext_iface' => 'wan', 'iface_array' => ['lan'], 'enable_stun' => false,
	'stun_host' => '', 'stun_port' => '', 'overridewanip' => '', 'download' => '100000', 'upload' => '50000', 'presentationurl' => '', 'modelnumber' => '',
	'logpackets' => true, 'sysuptime' => true, 'permdefault' => true, 'acl' => ['allow  1024-65535 192.168.1.0/24 1024-65535']];
$save = static function (array $changes) use ($parse, $values): DOMDocument {
	$d = $parse();
	UpnpSettingsEditor::save($d, UpnpSettingsEditor::revision($d), $changes + $values);
	return $d;
};
netRefused(static fn() => $save(['iface_array' => ['wan']]), 'iface_array');
netRefused(static fn() => $save(['iface_array' => []]), 'iface_array');
netRefused(static fn() => $save(['enable_upnp' => false, 'enable_natpmp' => false]), 'enable_upnp');
netRefused(static fn() => $save(['upload' => '']), 'upload');
netRefused(static fn() => $save(['overridewanip' => 'nonsense']), 'overridewanip');
netRefused(static fn() => $save(['modelnumber' => "a\nallow 0 0.0.0.0/0 0"]), 'modelnumber');
netRefused(static fn() => $save(['enable_stun' => true]), 'stun_host');
netRefused(static fn() => $save(['acl' => ['allow 1-2 10.0.0.1']]), 'acl');
netRefused(static fn() => $save(['acl' => ['allow 70000 10.0.0.1 1']]), 'acl');
$doc = $save([]);
$xml = (string)$doc->saveXML();
netCheck(str_contains($xml, '<miniupnpd><config><enable>on</enable>') && str_contains($xml, '<row><permuser>allow 1024-65535 192.168.1.0/24 1024-65535</permuser></row>'),
	'The pinned elements are written.');
$service = new UpnpService(static fn(array $argv, ?int $limit = null): CommandOutput => new CommandOutput(1, ''), $root,
	mac: static fn(string $device): string => '00:11:22:33:44:55');
$conf = (string)$service->configuration($doc);
foreach (['ext_ifname=em0', 'port=2189', 'listening_ip=em1', 'bitrate_down=100000000', 'packet_log=yes', 'system_uptime=yes', 'secure_mode=yes',
	'tag=FS_UPNP', 'model_number=2.0.0', 'enable_upnp=yes', 'enable_pcp_pmp=yes', 'deny 1-65535 0.0.0.0/0 1-65535'] as $line) {
	netCheck(str_contains($conf, "\n$line\n"), "miniupnpd.conf lacks $line:\n$conf");
}
netCheck(strpos($conf, 'allow 1024-65535') < strpos($conf, 'deny 1-65535'), 'The default deny follows the entries.');
netCheck(!str_contains($conf, 'listening_ip=em0'), 'Never listens on WAN.');
// A stored WAN selection is ignored.
$wan = $parse(str_replace('<iface_array>lan</iface_array>', '<iface_array>wan,lan</iface_array>', $xml));
netCheck(array_keys(UpnpSettings::fromDocument($wan)->internalBindings($wan)) === ['lan'], 'WAN is dropped at run time.');

$candidate = SavedCandidate::fromDocument($doc);
netCheck(str_contains($candidate->text, "nat-anchor \"miniupnpd\"\n") && str_contains($candidate->text, "rdr-anchor \"miniupnpd\"\n")
	&& str_contains($candidate->text, "anchor \"miniupnpd\"\n") && str_contains($candidate->text, 'tagged FS_UPNP')
	&& preg_match('/pass in on em1 inet proto udp from 192\.168\.1\.0\/24 to 239\.255\.255\.250 port 1900 /', $candidate->text) === 1,
	"UPnP policy:\n{$candidate->text}");
netCheck(strpos($candidate->text, 'nat-anchor') < strpos($candidate->text, "\nnat on ") && strpos($candidate->text, 'rdr-anchor') > strpos($candidate->text, "\nnat on "),
	'The translation anchor precedes outbound NAT and the redirect anchor follows it.');
$restored = SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $candidate->input());
netCheck($restored->text === $candidate->text, 'The journal restores the same policy.');

$maps = UpnpService::parseMappings("rdr log quick on em0 inet proto tcp from any to any port = 50000 keep state label \"game \\\"x\\\"\" rtable 0 -> 192.168.1.5 port 3000\n"
	. "rdr quick on em0 inet proto udp from 203.0.113.4 port = 53 to 198.51.100.1 port = 4000 keep state rtable 0 -> 192.168.1.6 port 4001\nnat-anchor x all\n");
netCheck(count($maps) === 2 && $maps[0]['internal_address'] === '192.168.1.5' && $maps[0]['description'] === 'game "x"' && $maps[0]['protocol'] === 'TCP'
	&& $maps[1]['source_address'] === '203.0.113.4' && $maps[1]['source_port'] === '53' && $maps[1]['internal_port'] === '4001', json_encode($maps));
netCheck((UpnpForm::view($doc, $service)['upnpqueue'] ?? null) === '', 'The stored queue is offered, none by default.');

// ---- IGMP proxy -------------------------------------------------------------------------------------------------------------
$doc = $parse();
netRefused(static fn() => IgmpProxyEditor::saveSettings($doc, IgmpProxyEditor::revision($doc), true, false), 'enable');
$entry = static fn(string $ifname, string $type, array $networks = ['10.0.0.0/8']): array => ['ifname' => $ifname, 'type' => $type, 'threshold' => '',
	'networks' => $networks, 'descr' => 'tv'];
IgmpProxyEditor::saveEntry($doc, IgmpProxyEditor::revision($doc), null, $entry('wan', 'upstream'));
netRefused(static fn() => IgmpProxyEditor::saveEntry($doc, IgmpProxyEditor::revision($doc), null, $entry('lan', 'upstream')), 'type');
netRefused(static fn() => IgmpProxyEditor::saveEntry($doc, IgmpProxyEditor::revision($doc), null, $entry('wan', 'downstream')), 'ifname');
netRefused(static fn() => IgmpProxyEditor::saveEntry($doc, IgmpProxyEditor::revision($doc), null, $entry('lan', 'downstream', ['10.0.0.1'])), 'networks');
netRefused(static fn() => IgmpProxyEditor::saveEntry($doc, IgmpProxyEditor::revision($doc), null, ['threshold' => '300'] + $entry('lan', 'downstream')), 'threshold');
IgmpProxyEditor::saveEntry($doc, IgmpProxyEditor::revision($doc), null, $entry('lan', 'downstream', []));
IgmpProxyEditor::saveSettings($doc, IgmpProxyEditor::revision($doc), true, true);
$ran = [];
$proxy = new IgmpProxyService($root, control: static function (string $verb, bool $verbose) use (&$ran): bool {
	$ran[] = $verb . ($verbose ? ' -v' : '');
	return true;
}, devices: static fn(): array => ['em0', 'em1', 'tun9']);
netCheck($proxy->pending($doc), 'Saved changes wait for Apply.');
$proxy->apply($doc);
netCheck($ran === ['stop', 'start -v'] && !$proxy->pending($doc), 'Apply restarts: ' . implode(',', $ran));
$conf = (string)file_get_contents($root . IgmpProxyService::CONFIG);
netCheck(str_contains($conf, "quickleave\n") && str_contains($conf, "phyint em0 upstream ratelimit 0 threshold 1\naltnet 10.0.0.0/8\n")
	&& str_contains($conf, "phyint em1 downstream ratelimit 0 threshold 1\n") && str_contains($conf, "phyint tun9 disabled\n"), $conf);
$candidate = SavedCandidate::fromDocument($doc);
netCheck(substr_count($candidate->text, 'proto igmp') === 4 && str_contains($candidate->text, 'allow-opts') && !str_contains($candidate->text, 'miniupnpd'),
	"IGMP permits:\n{$candidate->text}");
netCheck(count(IgmpProxyForm::view($doc, $proxy)['entries']) === 2, 'The list shows both entries.');
IgmpProxyEditor::deleteEntry($doc, IgmpProxyEditor::revision($doc), 0);
netCheck($proxy->configuration($doc) === null && ServicePermits::fromDocument($doc) === null, 'Without an upstream there is no proxy and no permit.');

// ---- SNMP -------------------------------------------------------------------------------------------------------------------
$form = ['enable' => true, 'pollport' => '161', 'syslocation' => 'rack 1', 'syscontact' => 'ops', 'rocommunity' => 's3cret-community', 'trapenable' => true,
	'trapserver' => '192.168.1.10', 'trapserverport' => '162', 'trapstring' => 'trap-secret', 'mibii' => false, 'netgraph' => true, 'pf' => true,
	'hostres' => true, 'ucd' => false, 'regex' => false, 'ipprotocol' => 'inet4', 'bindip' => ['lan', 'lo0']];
$snmpSave = static function (array $changes) use ($parse, $form): DOMDocument {
	$d = $parse();
	SnmpSettingsEditor::save($d, SnmpSettingsEditor::revision($d), $changes + $form);
	return $d;
};
netRefused(static fn() => $snmpSave(['rocommunity' => '']), 'rocommunity');
netRefused(static fn() => $snmpSave(['rocommunity' => "x\"\nwrite := 1"]), 'rocommunity');
netRefused(static fn() => $snmpSave(['syslocation' => '$(read)']), 'syslocation');
netRefused(static fn() => $snmpSave(['pollport' => '70000']), 'pollport');
netRefused(static fn() => $snmpSave(['trapserver' => 'not a host']), 'trapserver');
netRefused(static fn() => $snmpSave(['bindip' => ['nowhere']]), 'bindip');
netRefused(static fn() => $snmpSave(['bindip' => []]), 'bindip');
$doc = $snmpSave([]);
$devices = ['em1' => ['inet' => [['address' => '192.168.1.1']], 'inet6' => []]];
$snmp = new SnmpService(static fn(array $argv, ?int $limit = null): CommandOutput => new CommandOutput(1, ''), $root, devices: static fn(): array => $devices);
$conf = (string)$snmp->configuration($doc);
netCheck(str_contains($conf, "read := \"s3cret-community\"\n") && str_contains($conf, "begemotSnmpdTransInetStatus.1.4.192.168.1.1.161.1 = 4\n")
	&& str_contains($conf, "begemotSnmpdTransInetStatus.1.4.127.0.0.1.161.1 = 4\n") && !str_contains($conf, '0.0.0.0')
	&& str_contains($conf, 'snmp_mibII.so') && str_contains($conf, 'snmp_hostres.so') && str_contains($conf, "trap := \"trap-secret\"\n")
	&& str_contains($conf, 'begemotSnmpdCommunityDisable = 1') && str_ends_with(rtrim($conf), 'begemotNgControlNodeName = "snmpd"'), $conf);
netCheck(ServicePermits::fromDocument($doc) === null, 'SNMP adds no firewall permit.');
$view = SnmpForm::view($doc, $snmp);
netCheck(!str_contains((string)json_encode($view), 's3cret') && !str_contains((string)json_encode($view), 'trap-secret') && $view['hasCommunity'],
	'The communities are never sent.');
SnmpSettingsEditor::save($doc, SnmpSettingsEditor::revision($doc), ['rocommunity' => '', 'trapstring' => ''] + $form);
netCheck(SnmpSettings::fromDocument($doc)->texts['rocommunity'] === 's3cret-community', 'An empty field keeps the stored community.');
// A selection that resolves to nothing never listens everywhere.
$empty = new SnmpService(static fn(array $argv, ?int $limit = null): CommandOutput => new CommandOutput(1, ''), $root, devices: static fn(): array => []);
$only = $snmpSave(['bindip' => ['lan']]);
netCheck($empty->addresses($only) === [], 'No address.');
try {
	$empty->configuration($only);
	throw new RuntimeException('Expected SNMP to stay stopped.');
} catch (\FreeSense\System\StepFailure) {}
$six = $snmpSave(['bindip' => ['all'], 'ipprotocol' => 'inet46']);
netCheck(str_contains((string)$snmp->configuration($six), 'begemotSnmpdTransInetStatus.2.16.' . str_repeat('0.', 16) . '161.1 = 4'), 'All over IPv6.');

// ---- 1.2 import -------------------------------------------------------------------------------------------------------------
$sections = '<snmpd><enable></enable><rocommunity>public</rocommunity><pollport>161</pollport><bindip>lan</bindip><modules><mibii></mibii></modules></snmpd>'
	. '<igmpproxy><enable></enable><igmpentry><ifname>wan</ifname><type>upstream</type><address>10.0.0.0/8</address></igmpentry>'
	. '<igmpentry><ifname>lan</ifname><type>downstream</type></igmpentry></igmpproxy>'
	. '<installedpackages><miniupnpd><config><enable>on</enable><enable_upnp>on</enable_upnp><ext_iface>wan</ext_iface><iface_array>lan,wan</iface_array>'
	. '<upnpqueue>qUPnP</upnpqueue><row><permuser>deny 1-65535 0.0.0.0/0 1-65535</permuser></row></config></miniupnpd></installedpackages>';
$imported = ConfigurationImporter12::analyse(str_replace('<aliases>', $sections . '<aliases>', $factory));
$report = implode(' | ', [...$imported['report']['unsupported'], ...$imported['report']['required']]);
netCheck($report === '', "Import: $report");
$doc = $parse($imported['xml']);
netCheck(SnmpSettings::fromDocument($doc)->enabled && SnmpSettings::fromDocument($doc)->bind === ['lan'], 'SNMP imported.');
netCheck(!SnmpSettings::fromDocument($doc)->modules['pf'], 'Only the stored modules load.');
netCheck(ServicePermits::fromDocument($doc)?->upnp() === true && count(ServicePermits::fromDocument($doc)->input['igmp']) === 2, 'Permits follow the import.');
// Unusable bind addresses or access list entries switch the service off instead of widening it.
$broken = ConfigurationImporter12::analyse(str_replace('<aliases>', str_replace(['<bindip>lan</bindip>', 'deny 1-65535 0.0.0.0/0 1-65535'],
	['<bindip>opt9</bindip>', 'deny everything'], $sections) . '<aliases>', $factory));
$doc = $parse($broken['xml']);
netCheck(!SnmpSettings::fromDocument($doc)->enabled && !UpnpSettings::fromDocument($doc)->enabled && $broken['report']['required'] === []
	&& count($broken['report']['unsupported']) === 2, json_encode($broken['report']));

echo "UPnP, IGMP proxy, SNMP, their firewall permits and 1.2 import passed.\n";
