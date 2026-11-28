<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Dns\ResolverStatus;
use FreeSense\Http\FormInput;
use FreeSense\Http\Ntp\NtpForm;
use FreeSense\System\CommandOutput;
use FreeSense\System\Ntp\NmeaCommands;
use FreeSense\System\Ntp\NtpConfig;
use FreeSense\System\Ntp\NtpService;
use FreeSense\System\Ntp\NtpSettings;
use FreeSense\System\Ntp\NtpSettingsEditor;
use FreeSense\System\Ntp\NtpStatus;
use FreeSense\System\StepFailure;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function ntpCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

function ntpRefused(callable $run, string $field, string $text): void {
	try {
		$run();
	} catch (InvalidField $error) {
		ntpCheck($error->field === $field && str_contains($error->getMessage(), $text), "Wrong refusal: {$error->field} {$error->getMessage()}");
		return;
	}
	throw new RuntimeException("Expected a refusal of $field ($text).");
}

// ---- A pinned 1.2 configuration (synthetic) ---------------------------------------------------------------------------------
$key = base64_encode('s3cret-md5');
$leap = base64_encode("#\$ 3929093563\n#@ 4026240000\n2272060800 10 # 1 Jan 1972\n");
$init = base64_encode("\$PUBX,40,GGA,1,1,1,1,0,0*5A\r\n\$PUBX,40,RMC,1,1,1,1,0,0*47\r\n");
$xml = <<<XML
<?xml version="1.0"?>
<freesense format="2.0">
	<system><hostname>fw</hostname><timeservers>0.freesense.pool.ntp.org time.example.net peer.example.net 192.0.2.10</timeservers><ipv6allow/></system>
	<interfaces><lan><enable/><if>em1</if><descr>LAN</descr><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan>
		<wan><enable/><if>em0</if><ipaddr>dhcp</ipaddr></wan></interfaces>
	<ntpd>
		<enable>enabled</enable><interface>lan,lo0</interface><prefer>time.example.net </prefer><noselect>192.0.2.10 </noselect>
		<ispeer>peer.example.net </ispeer><isauth>time.example.net </isauth>
		<orphan>10</orphan><ntpmaxpeers>7</ntpmaxpeers><ntpminpoll>6</ntpminpoll><ntpmaxpoll>10</ntpmaxpoll><dnsresolv>inet</dnsresolv>
		<logpeer>yes</logpeer><loopstats>yes</loopstats><leapsec>$leap</leapsec>
		<serverauth>yes</serverauth><serverauthkey>$key</serverauthkey><serverauthkeyid>5</serverauthkeyid><serverauthalgo>md5</serverauthalgo>
		<kod>on</kod><noquery>yes</noquery>
		<restrictions><row><acl_network>10.0.0.0</acl_network><mask>8</mask><nomodify>yes</nomodify><notrap>yes</notrap></row>
			<row><acl_network>2001:db8::</acl_network><mask>32</mask><kod>yes</kod></row>
			<row><acl_network>127.0.0.0</acl_network><mask>8</mask></row></restrictions>
		<gps><type>U-Blox</type><port>cuau0</port><speed>16</speed><nmea>3</nmea><fudge1>0.155</fudge1><fudge2>0.400</fudge2>
			<flag1>yes</flag1><flag3>yes</flag3><refid>GPS</refid><initcmd>$init</initcmd><gpsminpoll>4</gpsminpoll><gpsmaxpoll>omit</gpsmaxpoll></gps>
		<pps><port>cuau1</port><fudge1>0.01</fudge1><flag3>yes</flag3><refid>PPS</refid><ppsminpoll></ppsminpoll><ppsmaxpoll>6</ppsmaxpoll></pps>
	</ntpd>
	<unrelated><keep attr-less="no">x</keep></unrelated>
</freesense>
XML;
$document = ConfigurationDocument::parse($xml);
$s = NtpSettings::fromDocument($document);
ntpCheck($s->enabled && $s->interfaces === ['lan', 'lo0'], 'Enable and interfaces.');
ntpCheck(array_column($s->servers, 'type') === ['pool', 'server', 'peer', 'server']
	&& $s->servers[1]['prefer'] && $s->servers[1]['auth'] && $s->servers[3]['noselect'], 'Server rows from the per-server lists.');
ntpCheck($s->general['serverauthkey'] === 's3cret-md5' && $s->general['ntporphan'] === '10' && $s->general['logpeer'] && !$s->general['logsys'], 'General values.');
ntpCheck($s->defaults === ['kod' => false, 'nomodify' => true, 'noquery' => true, 'noserve' => false, 'nopeer' => true, 'notrap' => true],
	'Inverted default restrictions: ' . json_encode($s->defaults));
ntpCheck($s->gps['gpsnmea'] === ['1', '2'] && $s->gps['gpsprefer'] && $s->gps['gpsflag1'] && !$s->gps['gpsflag2'], 'GPS values.');

// ---- ntpd.conf: line for line as 1.2 system_ntp_configure() ----------------------------------------------------------------
$config = new NtpConfig($s);
$text = $config->render(['lan' => 'em1', 'wan' => 'em0', 'lo0' => 'lo0'], true, true);
foreach ([
	"tinker panic 0 \n", "keys /var/etc/ntp.keys \ntrustedkey 5 \nrequestkey 5 \ncontrolkey 5 \n", "tos orphan 10 maxclock 7\n",
	"server 127.127.22.0 minpoll 4 maxpoll 6 prefer\nfudge 127.127.22.0 time1 0.01 flag3 1 refid PPS\n",
	"server 127.127.20.0 mode 19 minpoll 4 prefer\nfudge 127.127.20.0 time1 0.155 time2 0.400 flag1 1 flag3 1 refid GPS\n",
	"pool -4 0.freesense.pool.ntp.org iburst minpoll 6 maxpoll 10\n", "server -4 time.example.net iburst minpoll 6 maxpoll 10 prefer key 5 \n",
	"peer -4 peer.example.net minpoll 6 maxpoll 10\n", "server -4 192.0.2.10 iburst minpoll 6 maxpoll 10 noselect\n",
	"enable stats\nstatistics loopstats\nstatsdir /var/log/ntp\nlogconfig =syncall +clockall +peerall\ndriftfile /var/db/ntpd.drift\n",
	"restrict default nomodify noquery nopeer notrap\nrestrict -6 default nomodify noquery nopeer notrap\nrestrict source nomodify noquery notrap",
	"\nrestrict 10.0.0.0 mask 255.0.0.0  nomodify notrap \nrestrict 2001:db8:: mask ffff:ffff::  kod limited \nrestrict 127.0.0.0 mask 255.0.0.0  \n",
	"leapfile /var/db/leap-seconds\ninterface ignore all\ninterface ignore wildcard\ninterface listen em1\ninterface listen lo0\n",
] as $expected) {
	ntpCheck(str_contains($text, $expected), "ntpd.conf lacks: " . json_encode($expected) . "\n$text");
}
ntpCheck($config->keys() === "5 MD5 s3cret-md5\n" && str_contains((string)$config->leap(), '2272060800 10'), 'Keys and leap texts.');
$plain = (new NtpConfig(NtpSettings::fromDocument(ConfigurationDocument::parse('<freesense format="2.0"><system/></freesense>'))))->render([], false, false);
ntpCheck(str_contains($plain, "tos orphan 12 maxclock 5\n") && str_contains($plain, "pool pool.ntp.org iburst maxpoll 9\n")
	&& str_contains($plain, "restrict default kod limited nomodify nopeer notrap\nrestrict -6 default kod limited nomodify nopeer notrap\nrestrict source kod limited nomodify notrap")
	&& !str_contains($plain, 'GPS') && !str_contains($plain, 'interface listen'), "Defaults of an empty configuration:\n$plain");
ntpCheck(!str_contains($config->render([], false, false), '127.127.'), 'Reference clocks need prepared devices.');
ntpCheck(NtpConfig::mask('192.0.2.0', '33') === null && NtpConfig::mask('2001:db8::', '64') === 'ffff:ffff:ffff:ffff::', 'Masks.');

// ---- Editor: validation, 1.2 element names, unrelated sections byte-for-byte --------------------------------------------------
$revision = NtpSettingsEditor::revision($document);
$choices = ['lan' => 'LAN (em1)', 'wan' => 'WAN (em0)', 'lo0' => 'Localhost'];
$base = ['enable' => true, 'interface' => ['lan'], 'servers' => [
		['server' => 'Time.Example.NET', 'prefer' => true, 'noselect' => false, 'auth' => false, 'type' => 'server'],
		['server' => '2.pool.ntp.org', 'prefer' => false, 'noselect' => false, 'auth' => false, 'type' => 'pool'],
		['server' => '', 'prefer' => false, 'noselect' => false, 'auth' => false, 'type' => 'server']],
	'ntpmaxpeers' => '', 'ntporphan' => '', 'ntpminpoll' => '', 'ntpmaxpoll' => 'omit', 'statsgraph' => false, 'logpeer' => false, 'logsys' => true,
	'clockstats' => false, 'loopstats' => false, 'peerstats' => false, 'leaptext' => '', 'dnsresolv' => 'auto', 'serverauth' => true,
	'serverauthkeyid' => 7, 'serverauthkey' => '', 'serverauthalgo' => 'md5'];
$unrelated = static fn(DOMDocument $doc): string => $doc->getElementsByTagName('unrelated')->item(0)->C14N()
	. $doc->getElementsByTagName('interfaces')->item(0)->C14N();
$before = $unrelated($document);
ntpRefused(static fn() => NtpSettingsEditor::saveSettings($document, $revision, ['interface' => ['opt9']] + $base, $choices), 'interface', 'not an interface');
ntpRefused(static fn() => NtpSettingsEditor::saveSettings($document, $revision, ['ntpmaxpeers' => '30'] + $base, $choices), 'ntpmaxpeers', 'between 4 and 25');
ntpRefused(static fn() => NtpSettingsEditor::saveSettings($document, $revision, ['ntporphan' => '0'] + $base, $choices), 'ntporphan', 'Orphan');
ntpRefused(static fn() => NtpSettingsEditor::saveSettings($document, $revision, ['ntpminpoll' => '10', 'ntpmaxpoll' => '6'] + $base, $choices), 'ntpminpoll', 'higher');
ntpRefused(static fn() => NtpSettingsEditor::saveSettings($document, $revision, ['servers' => [['server' => 'x.pool.ntp.org', 'prefer' => false,
	'noselect' => true, 'auth' => false, 'type' => 'server']]] + $base, $choices), 'servers', "'No Select' for pools");
ntpRefused(static fn() => NtpSettingsEditor::saveSettings($document, $revision, ['servers' => [['server' => 'bad host', 'prefer' => false,
	'noselect' => false, 'auth' => false, 'type' => 'server']]] + $base, $choices), 'servers', 'valid domain names');
ntpRefused(static fn() => NtpSettingsEditor::saveSettings($document, $revision, ['serverauthalgo' => 'sha1', 'serverauthkey' => 'abc'] + $base, $choices), 'serverauthkey', 'SHA1');
ntpRefused(static fn() => NtpSettingsEditor::saveSettings($document, $revision, ['leaptext' => "a\x01b"] + $base, $choices), 'leaptext', 'plain text');
try {
	NtpSettingsEditor::saveSettings($document, str_repeat('0', 64), $base, $choices);
	ntpCheck(false, 'A stale revision must be refused.');
} catch (DomainException) {
}
NtpSettingsEditor::saveSettings($document, $revision, $base, $choices);
$after = NtpSettings::fromDocument($document);
$ntpd = $document->getElementsByTagName('ntpd')->item(0);
$child = static fn(string $name): ?string => ($node = (new DOMXPath($document))->query("/freesense/ntpd/$name")->item(0)) === null ? null : $node->textContent;
ntpCheck((new DOMXPath($document))->query('/freesense/system/timeservers')->item(0)->textContent === 'time.example.net 2.pool.ntp.org', 'Time servers stored.');
ntpCheck($child('prefer') === 'time.example.net ' && $child('ispool') === '2.pool.ntp.org ' && $child('isauth') === null && $child('noselect') === null, 'Per-server lists.');
ntpCheck($child('serverauthkey') === $key && $child('serverauthkeyid') === '7' && $child('logsys') === 'yes' && $child('logpeer') === null
	&& $child('interface') === 'lan' && $child('orphan') === '' && $child('ntpmaxpeers') === null && $child('leapsec') === null,
		'Settings elements (empty key keeps the stored one).');
ntpCheck($child('kod') === 'on' && $child('gps/port') === 'cuau0' && $child('restrictions/row/acl_network') === '10.0.0.0', 'Other tabs untouched.');
ntpCheck($unrelated($document) === $before, 'Unrelated sections must stay byte-for-byte unchanged.');

$revision = NtpSettingsEditor::revision($document);
$aclRow = static fn(string $network, string $mask, array $on = []): array => ['acl_network' => $network, 'mask' => $mask]
	+ array_fill_keys($on, true) + array_fill_keys(NtpSettings::ACL_FLAGS, false);
$acls = ['kod' => true, 'nomodify' => true, 'noquery' => false, 'noserve' => true, 'nopeer' => false, 'notrap' => true,
	'rows' => [$aclRow('192.168.1.0', '24', ['noquery']), $aclRow('', ''), $aclRow('fd00::', '8')]];
ntpRefused(static fn() => NtpSettingsEditor::saveAcls($document, $revision, ['rows' => [$aclRow('192.168.1.0', '40')]] + $acls), 'rows', 'IPv4 netmask');
ntpRefused(static fn() => NtpSettingsEditor::saveAcls($document, $revision, ['rows' => [$aclRow('nonsense', '8')]] + $acls), 'rows', 'valid IP address');
NtpSettingsEditor::saveAcls($document, $revision, $acls);
$after = NtpSettings::fromDocument($document);
ntpCheck($child('kod') === null && $child('nopeer') === 'on' && $child('noserve') === 'yes' && $child('noquery') === null, 'Default restrictions stored inverted as in 1.2.');
ntpCheck(count($after->restrictions) === 2 && $after->restrictions[0]['noquery'] && $after->restrictions[1]['acl_network'] === 'fd00::',
	'Custom rows replaced, empty row dropped: ' . json_encode($after->restrictions));

$revision = NtpSettingsEditor::revision($document);
$gps = ['gpstype' => 'Generic', 'gpsport' => 'cuau0', 'gpsspeed' => '0', 'autobaudinit' => false, 'gpsnmea' => ['1', '8'], 'processpgrmf' => false,
	'gpsfudge1' => '0', 'gpsfudge2' => '0.400', 'gpsstratum' => '', 'gpsminpoll' => '', 'gpsmaxpoll' => '', 'gpsprefer' => false, 'gpsnoselect' => true,
	'gpsflag1' => true, 'gpsflag2' => false, 'gpsflag3' => true, 'gpsflag4' => false, 'gpssubsec' => true, 'extstatus' => true, 'gpsrefid' => '',
	'gpsinitcmd' => "PMTK314,0,1,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n", 'autocorrect_initcmd' => true];
ntpRefused(static fn() => NtpSettingsEditor::saveGps($document, $revision, ['gpsport' => 'cuau7'] + $gps, ['cuau0']), 'gpsport', 'listed serial port');
ntpRefused(static fn() => NtpSettingsEditor::saveGps($document, $revision, ['gpsfudge2' => '1e3'] + $gps, ['cuau0']), 'gpsfudge2', 'decimal');
ntpRefused(static fn() => NtpSettingsEditor::saveGps($document, $revision, ['gpsrefid' => 'TOOLONG'] + $gps, ['cuau0']), 'gpsrefid', 'Clock ID');
NtpSettingsEditor::saveGps($document, $revision, $gps, ['cuau0']);
ntpCheck($child('gps/prefer') === 'on' && $child('gps/nmea') === '9' && $child('gps/speed') === null && $child('gps/noselect') === 'yes'
	&& base64_decode((string)$child('gps/initcmd')) === '$PMTK314,0,1,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0*'
		. NmeaCommands::checksum('PMTK314,0,1,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0') . "\r\n"
	&& $child('gps/nmeaset/GPRMC') === '1' && $child('gps/nmeaset/GPGGA') === '1', 'GPS elements as in 1.2 (inverted prefer, NMEA sum, corrected init, nmeaset).');
$gpsText = (new NtpConfig(NtpSettings::fromDocument($document)))->render([], true, false);
ntpCheck(
	str_contains($gpsText,
	"server 127.127.20.0 mode 137 minpoll 4 maxpoll 4 noselect \nfudge 127.127.20.0 time1 0 time2 0.400 flag1 1 flag3 1\n"), "GPS refclock line:\n$gpsText");
NtpSettingsEditor::saveGps($document, NtpSettingsEditor::revision($document), ['gpsport' => ''] + $gps, ['cuau0']);
ntpCheck($child('gps/type') === 'Generic' && $child('gps/port') === null, 'No port keeps only the type, as in 1.2.');

$revision = NtpSettingsEditor::revision($document);
$pps = ['ppsport' => 'cuau1', 'ppsfudge1' => '0.2', 'ppsstratum' => '1', 'ppsminpoll' => '4', 'ppsmaxpoll' => '3', 'ppsflag2' => true, 'ppsflag3' => false,
	'ppsflag4' => false, 'ppsrefid' => 'DCF'];
ntpRefused(static fn() => NtpSettingsEditor::savePps($document, $revision, $pps, ['cuau1']), 'ppsminpoll', 'higher');
NtpSettingsEditor::savePps($document, $revision, ['ppsmaxpoll' => '5'] + $pps, ['cuau1']);
ntpCheck($child('pps/port') === 'cuau1' && $child('pps/flag2') === 'yes' && $child('pps/stratum') === '1' && $child('pps/refid') === 'DCF', 'PPS elements.');
NtpSettingsEditor::savePps($document, NtpSettingsEditor::revision($document), ['ppsport' => '', 'ppsmaxpoll' => '5'] + $pps, ['cuau1']);
ntpCheck($child('pps/port') === null, 'No PPS port removes the block.');
ntpCheck($unrelated($document) === $before, 'Unrelated sections unchanged after all four tabs.');

// ---- Service: files, rc.conf.d and argument vectors on a fake host --------------------------------------------------------------
$root = sys_get_temp_dir() . '/ntp-test-' . bin2hex(random_bytes(4));
mkdir("$root/dev", 0700, true);
$calls = [];
$running = false;
$fail = null;
$runner = static function (array $argv, ?int $limit = null) use (&$calls, &$running, &$fail): CommandOutput {
	$calls[] = $argv;
	if ($argv[0] === '/usr/sbin/service') {
		if ($fail === $argv[2]) return new CommandOutput(1, '');
		if (in_array($argv[2], ['onestart', 'onerestart'], true)) $running = true;
		if ($argv[2] === 'onestop') $running = false;
		return new CommandOutput($argv[2] === 'onestatus' && !$running ? 1 : 0, '');
	}
	return new CommandOutput(0, '');
};
$service = new NtpService($runner, $root, serialPorts: static fn(): array => ['cuau0']);
NtpSettingsEditor::saveSettings($document, NtpSettingsEditor::revision($document), ['serverauth' => false] + $base, $choices);
$message = $service->apply($document);
ntpCheck($message === 'NTP settings applied and the NTP service started.' && $calls === [['/usr/sbin/service', 'ntpd', 'onestatus'],
	['/usr/sbin/service', 'ntpd', 'onestart'], ['/usr/sbin/service', 'ntpd', 'onestatus']], 'Start argv: ' . json_encode($calls));
ntpCheck(str_contains((string)file_get_contents("$root/var/etc/ntpd.conf"), "server time.example.net iburst prefer\n")
	&& file_get_contents("$root/etc/rc.conf.d/ntpd") === "# Managed by FreeSense (Services > NTP).\nntpd_enable=\"YES\"\nntpd_config=\"/var/etc/ntpd.conf\"\nntpd_sync_on_start=\"YES\"\n"
	&& !is_file("$root/var/etc/ntp.keys") && is_dir("$root/var/log/ntp"), 'Rendered files.');
$calls = [];
ntpCheck($service->apply($document) === 'NTP settings applied and the NTP service restarted.' && $calls[1] === ['/usr/sbin/service', 'ntpd', 'onerestart'], 'Restart.');
$fail = 'onerestart';
try {
	$service->apply($document);
	ntpCheck(false, 'A failed restart must be reported.');
} catch (StepFailure $failure) {
	ntpCheck(str_contains($failure->getMessage(), 'could not be started'), 'Failure text.');
}
$fail = null;
NtpSettingsEditor::saveSettings($document, NtpSettingsEditor::revision($document), ['enable' => false, 'serverauth' => false] + $base, $choices);
$calls = [];
ntpCheck($service->apply($document) === 'NTP is disabled.' && in_array(['/usr/sbin/service', 'ntpd', 'onestop'], $calls, true)
	&& !is_file("$root/var/etc/ntpd.conf") && str_contains((string)file_get_contents("$root/etc/rc.conf.d/ntpd"), 'ntpd_enable="NO"'),
		'Disable stops ntpd and removes the configuration.');
NtpSettingsEditor::saveSettings($document, NtpSettingsEditor::revision($document), ['serverauth' => true, 'serverauthkey' => 'abc'] + $base, $choices);
$service->render($document);
ntpCheck(file_get_contents("$root/var/etc/ntp.keys") === "7 MD5 abc\n"
	&& (PHP_OS_FAMILY === 'Windows' || (fileperms("$root/var/etc/ntp.keys") & 0777) === 0600), 'Private key file.');
array_map('unlink', array_filter(glob("$root/{,*/,*/*/,*/*/*/}*", GLOB_BRACE) ?: [], 'is_file'));

// ---- Status: ntpq output parsing ------------------------------------------------------------------------------------------------
$peers = "     remote                                   refid      st t when poll reach   delay   offset   jitter\n"
	. "=======================================================================================================\n"
	. " 0.freesense.pool.ntp.org                .POOL.          16 p    -   64    0   0.000   +0.000   0.000\n"
	. "*192.0.2.10                              .GPS.            1 u   33   64  377  12.345   -0.123   0.456\n"
	. "+2001:db8:aaaa:bbbb:cccc:dddd:eeee:1\n                                        198.51.100.1     2 u   12   64  377  20.100   +1.000   0.300\n"
	. " 203.0.113.9                             .INIT.          16 u    -   64    0   0.000   +0.000   0.000\n"
	. "x198.51.100.77                           192.0.2.1        3 u   40   64  377  30.000  +99.000   5.000\n";
$associations = "ind assid status  conf reach auth condition  last_event cnt\n===========================================================\n"
	. "  1 11111  8811   yes  none  none    reject    mobilize  1\n  2 22222  961a   yes   yes  none  sys.peer    sys_peer  1\n"
	. "  3 33333  941a   yes   yes  none candidate    sys_peer  1\n  4 44444  8011   yes    no  none    reject    mobilize  1\n"
	. "  5 55555  911a   yes   yes  none falsetick    sys_peer  1\n";
$parsed = NtpStatus::peers($peers, $associations);
ntpCheck(array_column($parsed, 'status') === ['Pool Placeholder', 'Active Peer', 'Candidate', 'Unreach/Pending', 'False Ticker'],
	'Peer states: ' . json_encode(array_column($parsed, 'status')));
ntpCheck($parsed[2]['server'] === '2001:db8:aaaa:bbbb:cccc:dddd:eeee:1' && $parsed[2]['refid'] === '198.51.100.1' && $parsed[1]['assid'] === '22222'
	&& $parsed[1]['tone'] === 'online' && $parsed[4]['state'] === 'falseticker', 'Wrapped wide line and associations: ' . json_encode($parsed));
ntpCheck(NtpStatus::summary($parsed) === ['synced' => true, 'server' => '192.0.2.10', 'stratum' => 2, 'reachable' => 3, 'configured' => 4], 'Summary tiles.');
$fix = NtpStatus::gps('status=0000, timecode="$GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W*6A"');
ntpCheck($fix !== null && $fix['ok'] && abs($fix['latitude'] - 48.1173) < 0.0001 && abs($fix['longitude'] - 11.516667) < 0.0001, 'GPRMC fix.');
$fix = NtpStatus::gps('timecode="$GPGGA,123519,4807.038,S,01131.000,W,1,08,0.9,545.4,M,46.9,M,,*47"');
ntpCheck($fix['latitude'] < 0 && $fix['longitude'] < 0 && $fix['satellites'] === 8 && $fix['altitude'] === '545.4 M', 'GPGGA fix.');
ntpCheck(NtpStatus::gps('nothing') === null && NtpStatus::gps('timecode="$GPXYZ,1"') === null, 'No fix.');
$seen = [];
$status = (new NtpStatus(static function (array $argv) use (&$seen, $peers, $associations): CommandOutput {
	$seen[] = $argv;
	return new CommandOutput(0, in_array('-pnw', $argv, true) ? $peers : (in_array('associations', $argv, true) ? $associations : ''));
}))->read(ConfigurationDocument::parse('<freesense format="2.0"><system/><ntpd><enable>enabled</enable></ntpd></freesense>'));
ntpCheck($status['summary']['synced'] && $seen[0] === ['/usr/bin/timeout', '-k', '1', '5', '/usr/bin/ntpq', '-pnw', '-4'], 'ntpq argv: ' . json_encode($seen));
$blocked = (new NtpStatus(static fn(): CommandOutput => throw new LogicException('must not run')))->read(ConfigurationDocument::parse(
	'<freesense format="2.0"><ntpd><restrictions><row><acl_network>127.0.0.0</acl_network><mask>8</mask><noquery/></row></restrictions></ntpd></freesense>'));
ntpCheck(!$blocked['queryAllowed'] && $blocked['peers'] === [], 'A localhost noquery row blocks ntpq like 1.2.');

// ---- Status > DNS Resolver parsing ---------------------------------------------------------------------------------------------
$infra = "192.0.2.53 example.org. ttl 812 ping 4 var 2 rtt 50 rto 50 tA 0 tAAAA 0 tother 0 ednsknown 1 edns 0 delay 0 lame dnssec 0 rec 0 A 0 other 0\n"
	. "2001:db8::53 . ttl expired rto 376\nnot-an-address x ttl 1\n";
$entries = ResolverStatus::infra($infra);
ntpCheck(count($entries) === 2 && $entries[0]['rtt'] === '50' && $entries[0]['ednsKnown'] === '1' && $entries[0]['lameOther'] === '0'
	&& $entries[1]['expired'] && $entries[1]['rto'] === '376' && $entries[1]['ttl'] === null, 'dump_infra columns: ' . json_encode($entries));
$counters = ResolverStatus::counters("total.num.queries=120\ntotal.num.cachehits=90\ntotal.recursion.time.avg=0.031250\nbogus=1\n");
ntpCheck($counters === ['queries' => '120', 'cacheHits' => '90', 'recursionAverage' => '0.031250'], 'Counters.');
$read = (new ResolverStatus(static fn(string $command): ?string => $command === 'dump_infra' ? $infra : "total.num.queries=3\n"))->read(true);
ntpCheck($read['running'] && $read['summary'] === ['servers' => 2, 'zones' => 2, 'averageRtt' => 50, 'expired' => 1]
	&& $read['counters']['queries'] === '3', 'Resolver read model.');
ntpCheck((new ResolverStatus(static fn(): ?string => null))->read(false)['running'] === false, 'Stopped resolver.');

// ---- Form descriptors and grants ------------------------------------------------------------------------------------------------
foreach (NtpForm::cases() as $form) {
	$schema = $form->schema($document, new NtpService($runner, $root, serialPorts: static fn(): array => ['cuau0']));
	ntpCheck($schema['maxRequestBytes'] === FormInput::limits($schema)[0] && isset($schema['fields']['revision']), "Schema of {$form->value}.");
	foreach ($schema['fields'] as $name => $field) ntpCheck(is_bool($field['required']), "{$form->value}.$name needs an explicit required flag.");
}
ntpCheck(NtpForm::Settings->schema($document)['fields']['serverauthkey']['sensitive'] === true, 'The key is a sensitive field.');
ntpCheck(!array_key_exists('serverauthkey', NtpForm::view($document, new NtpService($runner, $root, serialPorts: static fn(): array => []))), 'The key is never sent.');
ntpCheck(ApiPermission::EditNtpGps->permits(['page-services-ntpd-gps'], []) && !ApiPermission::EditNtpGps->permits(['page-services-ntpd'], [])
	&& !ApiPermission::EditNtp->permits(['page-services-ntpd', 'user-config-readonly'], []) && ApiPermission::NtpStatus->permits(['page-status-ntp'], [])
	&& ApiPermission::ResolverStatus->permits(['page-status-dns-resolver'], []) && !ApiPermission::ResolverStatus->permits(['page-status-ntp'], []),
		'Grants follow the 1.2 page privileges.');
echo "NtpServiceTest OK\n";
