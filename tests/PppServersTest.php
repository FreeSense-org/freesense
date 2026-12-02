<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Validation\InvalidField;
use FreeSense\Vpn\PppServer\L2tpSettings;
use FreeSense\Vpn\PppServer\MpdServerConfig;
use FreeSense\Vpn\PppServer\PppoeServers;
use FreeSense\Vpn\PppServer\PppServers;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function srvCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function srvRefused(callable $run, string $field): void {
	try {
		$run();
	} catch (InvalidField $error) {
		srvCheck($error->field === $field, "Expected a refusal of $field, got {$error->field}: {$error->getMessage()}");
		return;
	}
	throw new RuntimeException("Expected a refusal of $field.");
}

// Pinned 1.2 sections (synthetic): one PPPoE server with two users and RADIUS in the old nested layout, an L2TP server.
$xml = '<freesense format="2.0"><system><hostname>fw</hostname><dnsserver>192.0.2.200</dnsserver></system><interfaces>'
	. '<wan><enable/><if>em0</if><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet><upstream4>198.51.100.1</upstream4></wan>'
	. '<lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan><opt1><enable/><if>em2</if><descr>Users</descr></opt1></interfaces>'
	. '<unbound><enable/></unbound>'
	. '<pppoes><pppoe><remoteip>10.10.0.0</remoteip><localip>10.10.1.1</localip><mode>server</mode><interface>opt1</interface>'
	. '<n_pppoe_units>10</n_pppoe_units><n_pppoe_maxlogin>2</n_pppoe_maxlogin><pppoe_subnet>24</pppoe_subnet><paporchap>chap</paporchap>'
	. '<descr>Tenants</descr><pppoeid>1</pppoeid><username>alice:' . base64_encode('!pw"1') . ':10.10.0.5 bob:' . base64_encode('pw2') . '</username>'
	. '<radius><server><ip>192.0.2.10</ip><secret>rad$1</secret><port>1812</port><acctport>1813</acctport><enable></enable><nasip>192.0.2.1</nasip></server>'
	. '<accounting></accounting></radius></pppoe></pppoes>'
	. '<l2tp><remoteip>10.20.0.10</remoteip><localip>10.20.0.1</localip><l2tp_subnet>24</l2tp_subnet><mode>server</mode><interface>wan</interface>'
	. '<n_l2tp_units>5</n_l2tp_units><paporchap>chap-msv2</paporchap><secret>tun"nel</secret><radius><server></server><secret></secret></radius>'
	. '<user><name>zed</name><password>z1</password><ip></ip></user></l2tp></freesense>';
$doc = ConfigurationDocument::parse($xml);

$draft = PppoeServers::draft($doc);
$row = $draft['rows'][0];
srvCheck($row['id'] === '1' && $row['enable'] && $row['users'][0] === ['username' => 'alice', 'password' => '', 'ip' => '10.10.0.5']
	&& $row['radiusEnable'] && $row['radiusNasIp'] === '192.0.2.1' && $row['hasRadiusSecret'] && !isset($row['radiusSecret'])
	&& array_keys($draft['interfaces']) === ['wan', 'lan', 'opt1'], 'The pinned PPPoE server reads back without secrets.');

$stored = PppoeServers::stored(PppoeServers::elements($doc)[0]);
$files = (new MpdServerConfig(PppServers::dns($doc, '', '')))->pppoe($stored, 'em2');
foreach (['set ippool add p0 10.10.0.0 10.10.0.9', 'set iface name poes1-', 'set iface group pppoe', 'set ipcp ranges 10.10.1.1/32 ippool p0',
	'set ipcp dns 192.0.2.1 192.0.2.200', 'set auth max-logins 2', 'set pppoe iface em2', 'set link enable chap',
	'set radius server "192.0.2.10" "rad\\$1" 1812 1813', 'set auth enable radius-auth', 'set auth enable radius-acct', 'set radius me 192.0.2.1'] as $line) {
	srvCheck(str_contains($files['mpd.conf'], $line), "The PPPoE server configuration lacks: $line\n" . $files['mpd.conf']);
}
srvCheck($files['mpd.secret'] === "\n\nalice \"pw\\\"1\" 10.10.0.5\nbob \"pw2\" \n", 'The secrets file strips a leading "!" and quotes: ' . var_export($files['mpd.secret'], true));

// Edit: an empty user password keeps it, a new user needs one, the range start becomes its network.
$revision = PppoeServers::revision($doc);
$base = ['enable' => true, 'interface' => 'opt1', 'units' => 10, 'maxLogin' => 2, 'subnet' => 24, 'localip' => '10.10.1.1', 'remoteip' => '10.10.0.7',
	'paporchap' => 'chap', 'descr' => 'Tenants', 'dns1' => '', 'dns2' => '', 'radiusEnable' => false, 'radiusServer' => '192.0.2.10'];
srvRefused(fn() => PppoeServers::save($doc, $revision, '1', $base + ['users' => [['username' => 'carol', 'password' => '', 'ip' => '']]]), 'users');
srvRefused(fn() => PppoeServers::save($doc, $revision, '1', ['localip' => '10.10.0.3'] + $base + ['users' => []]), 'localip');
srvRefused(fn() => PppoeServers::save($doc, $revision, '1', ['interface' => 'opt9'] + $base + ['users' => []]), 'interface');
$saved = PppoeServers::save($doc, $revision, '1', $base + ['users' =>
	[['username' => 'alice', 'password' => '', 'ip' => ''], ['username' => 'carol', 'password' => 'c3', 'ip' => '']]]);
$after = PppoeServers::stored(PppoeServers::elements($doc)[0]);
srvCheck($after['remoteip'] === '10.10.0.0' && $after['users'][0]['password'] === '!pw"1' && $after['users'][1]['name'] === 'carol'
	&& !isset($after['radius']['server']['enable']) && $after['radius']['server']['secret'] === 'rad$1', 'The edit keeps passwords and secrets it was not given.');
$new = PppoeServers::save($doc, $saved['revision'], null, ['interface' => 'lan', 'localip' => '10.30.0.1', 'remoteip' => '10.31.0.0', 'enable' => false] + $base + ['users' => []]);
srvCheck($new['id'] === '2' && count(PppoeServers::elements($doc)) === 2, 'A second server takes the next identifier.');
PppoeServers::remove($doc, $new['revision'], '2');
srvCheck(count(PppoeServers::elements($doc)) === 1, 'The second server was removed.');

// L2TP: settings and users.
$l2tp = L2tpSettings::draft($doc);
srvCheck($l2tp['enable'] && $l2tp['paporchap'] === 'chap-msv2' && $l2tp['hasSecret'] && $l2tp['users'] === [['id' => '0', 'username' => 'zed', 'ip' => '']],
	'The pinned L2TP section reads back without secrets.');
$files = (new MpdServerConfig(['192.0.2.1']))->l2tp(L2tpSettings::stored($doc), '198.51.100.2');
foreach (['set ippool add p0 10.20.0.10 10.20.0.14', 'set iface name l2tps', 'set iface group l2tp', 'set link enable chap-msv2',
	'set l2tp self 198.51.100.2', 'set l2tp secret "tun\\"nel"', 'set ipcp dns 192.0.2.1'] as $line) {
	srvCheck(str_contains($files['mpd.conf'], $line), "The L2TP configuration lacks: $line\n" . $files['mpd.conf']);
}
srvCheck(!str_contains($files['mpd.conf'], 'radius'), 'L2TP without RADIUS writes no RADIUS lines.');
// The empty RADIUS elements a save without a server leaves behind are empty values, not "1".
srvCheck($l2tp['radiusServer'] === '' && !$l2tp['hasRadiusSecret'], 'Empty RADIUS elements read back as empty.');
srvRefused(fn() => L2tpSettings::save($doc, L2tpSettings::revision($doc), ['enable' => true, 'interface' => 'wan', 'localip' => '10.20.1.1',
	'remoteip' => '10.20.0.10', 'subnet' => 24, 'units' => 5, 'paporchap' => 'pap', 'radiusEnable' => true, 'radiusServer' => '192.0.2.10']), 'radiusSecret');
$rev = L2tpSettings::revision($doc);
srvRefused(fn() => L2tpSettings::saveUser($doc, $rev, null, ['username' => 'zed', 'password' => 'x']), 'username');
srvRefused(fn() => L2tpSettings::saveUser($doc, $rev, null, ['username' => 'amy', 'password' => '!x']), 'password');
$u = L2tpSettings::saveUser($doc, $rev, null, ['username' => 'Amy', 'password' => 'a1', 'ip' => '10.20.0.11']);
srvCheck(array_column(L2tpSettings::draft($doc)['users'], 'username') === ['Amy', 'zed'], 'Users stay sorted by name.');
$u = L2tpSettings::saveUser($doc, $u['revision'], '1', ['username' => 'zed', 'password' => '', 'ip' => '']);
srvCheck(L2tpSettings::stored($doc)['users'][1]['password'] === 'z1', 'An empty password keeps the stored one.');
srvRefused(fn() => L2tpSettings::save($doc, $u['revision'], ['enable' => true, 'interface' => 'wan', 'localip' => '198.51.100.2', 'remoteip' => '10.20.0.10',
	'subnet' => 24, 'units' => 5, 'paporchap' => 'chap']), 'localip');
$s = L2tpSettings::save($doc, $u['revision'], ['enable' => true, 'interface' => 'wan', 'localip' => '10.20.1.1', 'remoteip' => '10.20.0.10', 'subnet' => 24,
	'units' => 5, 'paporchap' => 'pap', 'radiusEnable' => true, 'radiusServer' => '192.0.2.10', 'radiusSecret' => 'r', 'dns1' => '192.0.2.53', 'mtu' => '1400']);
$stored = L2tpSettings::stored($doc);
srvCheck($stored['remoteip'] === '10.20.0.0' && $stored['secret'] === 'tun"nel' && $stored['radius']['enable'] === true && $stored['mtu'] === '1400'
	&& count($stored['users']) === 2, 'L2TP settings save keeps the secret and the users.');
$files = (new MpdServerConfig(PppServers::dns($doc, '192.0.2.53', '')))->l2tp($stored, null);
srvCheck(str_contains($files['mpd.conf'], 'set radius server 192.0.2.10 "r"') && str_contains($files['mpd.conf'], 'set auth disable internal')
	&& str_contains($files['mpd.conf'], 'set ipcp dns 192.0.2.53') && str_contains($files['mpd.conf'], 'set link mtu 1400'), 'L2TP with RADIUS.');

// Session events: logout drops the session states.
$calls = [];
$servers = new PppServers(command: static function (array $argv) use (&$calls) { $calls[] = $argv; return new \FreeSense\System\CommandOutput(0, ''); });
$servers->session('poes', false, ['poes1-0', 'inet', '10.10.1.1/32', '10.10.0.5', 'alice', '-']);
srvCheck($calls === [['/sbin/pfctl', '-i', 'poes1-0', '-Fs'], ['/sbin/pfctl', '-K', '10.10.0.5/32']], 'Logout drops the session states.');
try {
	$servers->session('poes', true, ['em0;rm', 'inet', '1.1.1.1', '2.2.2.2', 'x']);
	throw new LogicException('A foreign interface name was accepted.');
} catch (InvalidArgumentException) {
}
echo "PPPoE and L2TP servers: pinned sections, editor validation, mpd5 server files and session events passed.\n";
