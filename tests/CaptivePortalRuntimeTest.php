<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\Servers\RadiusTransport;
use FreeSense\CaptivePortal\PortalFiles;
use FreeSense\CaptivePortal\PortalRecords;
use FreeSense\CaptivePortal\Portal\PortalCgi;
use FreeSense\CaptivePortal\Runtime\ClientRules;
use FreeSense\CaptivePortal\Runtime\SessionManager;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/CaptivePortalFixture.php';

$login = ['accept' => 'Login', 'auth_user' => 'guest', 'auth_pass' => 'synthetic-pass'];

// The sign-in page, a wrong password, the missing privilege, then success: rules, pipes and the redirect.
$doc = portalDocument('<redirurl>https://example.org/welcome</redirurl>');
[$runtime, $native, $clock, $sink] = portalRuntime($doc);
$page = portalRequest($runtime, $doc);
portalCheck($page->status === 200 && str_contains($page->body, 'name="auth_user"') && str_contains($page->body, 'name="accept"')
	&& isset($page->headers['Content-Security-Policy']), 'sign-in page');
$moved = portalRequest($runtime, $doc, host: 'www.example.com');
portalCheck($moved->status === 302 && str_starts_with($moved->headers['Location'], 'http://10.9.0.1:8002/index.php?zone=lobby&redirurl=http%3A%2F%2Fwww.example.com'),
	'another host is sent to the portal: ' . json_encode($moved->headers));
$wrong = portalRequest($runtime, $doc, ['auth_pass' => 'nope'] + $login);
portalCheck(str_contains($wrong->body, 'Invalid credentials specified') && $runtime->sessions->sessions('lobby') === [] && $native->rules === [], 'wrong password');
$denied = portalRequest($runtime, $doc, ['auth_user' => 'plain'] + $login, ip: '10.9.0.21');
portalCheck(str_contains($denied->body, 'Access Denied') && $runtime->sessions->sessions('lobby') === [], 'privilege required');
$ok = portalRequest($runtime, $doc, $login);
portalCheck($ok->status === 302 && $ok->headers['Location'] === 'https://example.org/welcome', 'redirect after sign-in: ' . $ok->body);
[$session] = $runtime->sessions->sessions('lobby');
$anchor = 'cpzoneid_2_auth/10.9.0.20_32';
portalCheck($native->rules[$anchor] === ClientRules::session(2, '10.9.0.20', '02:00:00:00:00:20', (int)$session['pipeno'], (int)$session['pipeno'] + 1)
	&& str_contains($native->rules[$anchor], 'from 02:00:00:00:00:20 l3 from 10.9.0.20 tag cpzoneid_2_auth dnpipe 2000'), 'anchor rules: ' . $native->rules[$anchor]);
portalCheck(str_contains(implode("\n", $sink->lines), 'Zone: lobby - ACCEPT: guest, 02:00:00:00:00:20, 10.9.0.20')
	&& str_contains(implode("\n", $sink->lines), 'FAILURE: guest'), 'portalauth lines');
$connected = portalRequest($runtime, $doc);
portalCheck(str_contains($connected->body, 'name="logout_id" value="' . $session['sessionid'] . '"'), 'a signed-in client can disconnect');
// The address taken by another card sees neither the session nor can end it.
$other = portalRequest($runtime, $doc, ['logout_id' => (string)$session['sessionid']], mac: '02:00:00:00:00:99');
portalCheck(count($runtime->sessions->sessions('lobby')) === 1 && !str_contains($other->body, (string)$session['sessionid']), 'session stays bound to its card');
portalCheck(count($runtime->sessions->sessions('lobby')) === 1 && portalRequest($runtime, $doc, ['logout_id' => (string)$session['sessionid']], ip: '10.9.0.30')->status !== 500
	&& count($runtime->sessions->sessions('lobby')) === 1, 'logout only from the session address');
$native->commands = [];
portalRequest($runtime, $doc, ['logout_id' => (string)$session['sessionid']]);
portalCheck($runtime->sessions->sessions('lobby') === [] && $native->rules[$anchor] === '' && in_array('pfctl -q -k 10.9.0.20', $native->commands, true)
	&& in_array('dnctl -q pipe delete 2000', $native->commands, true) && $runtime->pipes->owned('lobby') === [], 'logout removes rules, states and pipes');

// Throttling: five failures, then refused even with the right password.
for ($i = 0; $i < 5; ++$i) portalRequest($runtime, $doc, ['auth_pass' => "x$i"] + $login, ip: '10.9.0.40');
$blocked = portalRequest($runtime, $doc, $login, ip: '10.9.0.40');
portalCheck($blocked->status === 429 && $runtime->sessions->sessions('lobby') === [], 'throttle');
$clock->now += 61;
portalCheck(portalRequest($runtime, $doc, $login, ip: '10.9.0.40')->status === 302, 'throttle window passes');

// A failing native command grants nothing and leaves no session.
$native->fail = '-a cpzoneid_2_auth/10.9.0.50_32 -f';
$failed = portalRequest($runtime, $doc, $login, ip: '10.9.0.50');
portalCheck($failed->status === 503 && $runtime->sessions->byAddress('lobby', '10.9.0.50') === null, 'fail closed');
$native->fail = null;

// MAC filtering on without a known MAC refuses; blocked MAC addresses are refused.
$none = portalRequest($runtime, $doc, $login, ip: '10.9.0.60', mac: null);
portalCheck(str_contains($none->body, 'An error occurred') && $runtime->sessions->byAddress('lobby', '10.9.0.60') === null, 'no MAC');
PortalRecords::Mac->save($doc, 'lobby', null, ['action' => 'block', 'mac' => '02:00:00:00:00:70']);
$mac = portalRequest($runtime, $doc, $login, ip: '10.9.0.70', mac: '02:00:00:00:00:70');
portalCheck(str_contains($mac->body, 'This MAC address has been blocked') && $runtime->sessions->byAddress('lobby', '10.9.0.70') === null, 'blocked MAC');

// Concurrent logins: disabled keeps the first, last keeps the newest.
$doc = portalDocument('<noconcurrentlogins></noconcurrentlogins>');
[$runtime] = portalRuntime($doc);
portalRequest($runtime, $doc, $login);
$second = portalRequest($runtime, $doc, $login, ip: '10.9.0.21', mac: '02:00:00:00:00:21');
portalCheck(str_contains($second->body, 'Reuse of identification not allowed') && count($runtime->sessions->sessions('lobby')) === 1, 'concurrent logins disabled');
$doc = portalDocument('<noconcurrentlogins>last</noconcurrentlogins><peruserbw/><bwdefaultdn>2000</bwdefaultdn><bwdefaultup>500</bwdefaultup>');
[$runtime, $native] = portalRuntime($doc);
portalRequest($runtime, $doc, $login);
portalRequest($runtime, $doc, $login, ip: '10.9.0.21', mac: '02:00:00:00:00:21');
$rows = $runtime->sessions->sessions('lobby');
portalCheck(count($rows) === 1 && $rows[0]['ip'] === '10.9.0.21', 'last login wins');
portalCheck(array_any($native->commands, static fn(string $c): bool => str_contains($c, 'config bw 500Kbit/s'))
	&& array_any($native->commands, static fn(string $c): bool => str_contains($c, 'config bw 2000Kbit/s')), 'per user bandwidth');

// Idle, hard timeout and quota are applied by the minute pass; ARP counters are not activity.
$doc = portalDocument('<timeout>60</timeout><idletimeout>5</idletimeout><trafficquota>1</trafficquota>');
[$runtime, $native, $clock, $sink] = portalRuntime($doc);
$arp = "@0 ether pass in quick proto 0x0806 from 02:00:00:00:00:20 l3 all tag cpzoneid_2_auth\n  [ Evaluations: 9  Packets: 9  Bytes: 500 ]\n"
	. '  [ Last Active Time: ' . gmdate('D M j H:i:s Y', $clock->now + 290) . " ]\n";
portalRequest($runtime, $doc, $login);
$native->counters = $arp . "@2 ether pass in quick l3 from 10.9.0.20 to any tag cpzoneid_2_auth dnpipe 2000\n  [ Evaluations: 3  Packets: 3  Bytes: 900 ]\n"
	. "  [ Last Active Time: N/A ]\n";
portalCheck(ClientRules::counters($native->counters) === ['in_bytes' => 900, 'in_packets' => 3, 'out_bytes' => 0, 'out_packets' => 0, 'last' => 0], 'counter parser');
$clock->now += 240;
$runtime->pruner->prune($doc);
portalCheck(count($runtime->sessions->sessions('lobby')) === 1, 'not idle yet');
$clock->now += 61;
$runtime->pruner->prune($doc);
portalCheck($runtime->sessions->sessions('lobby') === [] && str_contains(end($sink->lines), 'IDLE TIMEOUT'), 'idle timeout despite ARP traffic');
$native->counters = "@2 ether pass in quick l3 from 10.9.0.20 to any\n  [ Evaluations: 1  Packets: 900  Bytes: 2000000 ]\n";
portalRequest($runtime, $doc, $login);
$runtime->pruner->prune($doc);
portalCheck($runtime->sessions->sessions('lobby') === [] && str_contains(end($sink->lines), 'QUOTA EXCEEDED'), 'quota');
$native->counters = '';
portalRequest($runtime, $doc, $login);
$clock->now += 3601;
$runtime->pruner->prune($doc);
portalCheck($runtime->sessions->sessions('lobby') === [] && str_contains(end($sink->lines), 'SESSION TIMEOUT'), 'hard timeout');

// Pass-through credits, pass-through MAC auto entry and the static entry anchors.
$doc = portalDocument('<freelogins_count>1</freelogins_count><freelogins_resettimeout>1</freelogins_resettimeout>');
[$runtime] = portalRuntime($doc);
portalCheck(portalRequest($runtime, $doc)->status === 302 && count($runtime->sessions->sessions('lobby')) === 1, 'one free login');
$runtime->sessions->disconnectAll($doc, 'lobby', SessionManager::CAUSE_ADMIN, 'DISCONNECT');
portalCheck(str_contains(portalRequest($runtime, $doc)->body, 'name="auth_user"'), 'no credit left');
$doc = portalDocument('<passthrumacadd/><logoutwin_enable/>');
[$runtime, $native] = portalRuntime($doc);
portalRequest($runtime, $doc, $login);
$records = PortalRecords::Mac->all($doc, 'lobby');
portalCheck($runtime->sessions->sessions('lobby') === [] && count($records) === 1 && $records[0]['mac'] === '02:00:00:00:00:20'
	&& $records[0]['descr'] === 'Auto-added for user guest' && isset($native->rules['cpzoneid_2_passthrumac/020000000020']), 'pass-through auto entry');
PortalRecords::Ip->save($doc, 'lobby', null, ['ip' => '198.51.100.7', 'sn' => '32', 'dir' => 'to']);
PortalRecords::Hostname->save($doc, 'lobby', null, ['hostname' => 'allowed.example', 'dir' => 'both', 'bw_down' => '100']);
$runtime->entries->sync($doc, 'lobby', 2, true);
portalCheck(str_contains($native->rules['cpzoneid_2_allowedhosts/198.51.100.7_32'], 'ether pass in quick l3 to 198.51.100.7/32 tag cpzoneid_2_auth')
	&& !str_contains($native->rules['cpzoneid_2_allowedhosts/198.51.100.7_32'], 'l3 from')
	&& str_contains($native->rules['cpzoneid_2_allowedhosts/hostname_0'], 'table <cpzoneid_2_hostname_0> persist')
	&& in_array('pfctl -q -a cpzoneid_2_allowedhosts/hostname_0 -t cpzoneid_2_hostname_0 -T replace 203.0.113.9', $native->commands, true), 'allowed entries: ' . implode("\n", $native->commands));
PortalRecords::Ip->remove($doc, 'lobby', 0);
$runtime->entries->sync($doc, 'lobby', 2, true);
portalCheck($native->rules['cpzoneid_2_allowedhosts/198.51.100.7_32'] === '', 'a removed entry empties its anchor');
$runtime->entries->sync($doc, 'lobby', 2, false);
portalCheck($native->rules['cpzoneid_2_passthrumac/020000000020'] === '' && $runtime->pipes->owned('lobby') === [], 'a disabled zone has no entries');

// A custom page is text: placeholders are escaped, code is not run.
$doc = portalDocument('<customhtml/>');
PortalFiles::savePage($doc, 'lobby', 'html', '<?php system("id"); ?><form action="$PORTAL_ACTION$">#CLIENT_MAC# $PORTAL_MESSAGE$ #VOUCHER#</form>');
[$runtime] = portalRuntime($doc);
$custom = portalRequest($runtime, $doc, get: ['redirurl' => '"><script>']);
portalCheck(str_contains($custom->body, '<?php system') && str_contains($custom->body, '02:00:00:00:00:20')
	&& str_contains($custom->body, 'action="http://10.9.0.1:8002/index.php?zone=lobby"') && !str_contains($custom->body, '<script>'), 'custom page');

// The CGI entry: only plain bounded fields, no cross-site posts, arrays ignored.
$server = ['FS_ZONE' => 'lobby', 'REQUEST_METHOD' => 'POST', 'REMOTE_ADDR' => '10.9.0.20', 'HTTP_HOST' => '10.9.0.1:8002', 'REQUEST_URI' => '/index.php',
	'QUERY_STRING' => 'zone=other&auth_user[]=x', 'CONTENT_TYPE' => 'application/x-www-form-urlencoded', 'HTTPS' => ''];
$message = PortalCgi::message($server, 'auth_user=guest&accept=Login&zone=other');
portalCheck($message['zone'] === 'lobby' && $message['post']['auth_user'] === 'guest' && !isset($message['get']['auth_user']), 'zone from the listener only');
portalCheck(PortalCgi::message($server + ['HTTP_ORIGIN' => 'https://evil.example'], '') === null && PortalCgi::message($server, str_repeat('a', 20000)) === null, 'refusals');
$multipart = PortalCgi::message(['CONTENT_TYPE' => 'multipart/form-data; boundary=XX'] + $server,
	"--XX\r\nContent-Disposition: form-data; name=\"auth_user\"\r\n\r\nguest\r\n--XX--\r\n");
portalCheck($multipart['post'] === ['auth_user' => 'guest'], 'multipart fields');

// RADIUS: attributes of the answer apply to the session and accounting records are sent.
$radius = new class implements RadiusTransport {
	public array $sent = [];
	public function exchange(string $host, int $port, string $packet, int $timeout): ?string {
		$this->sent[] = [$port, $packet];
		$authenticator = substr($packet, 4, 16);
		$attributes = '';
		if (ord($packet[0]) === 1) {
			$vsa = static fn(int $vendor, int $type, int $value): string => chr(26) . chr(12) . pack('N', $vendor) . chr($type) . chr(6) . pack('N', $value);
			$attributes = chr(27) . chr(6) . pack('N', 120) . chr(25) . chr(5) . 'abc' . $vsa(14122, 8, 4000000);
		}
		$code = ord($packet[0]) === 1 ? 2 : 5;
		$header = pack('CCn', $code, ord($packet[1]), 20 + strlen($attributes));
		return $header . md5($header . $authenticator . $attributes . 'synthetic-secret', true) . $attributes;
	}
};
$server = '<authserver><refid>0123456789abc</refid><type>radius</type><name>aaa</name><host>192.0.2.5</host><radius_secret>synthetic-secret</radius_secret>'
	. '<radius_protocol>PAP</radius_protocol><disable_radius_msg_auth/></authserver>';
$doc = portalDocument('<radacct_enable/><radacct_server>aaa</radacct_server><radiussession_timeout/><radiusperuserbw/><reauthenticateacct>none</reauthenticateacct>', $server);
(new DOMXPath($doc))->query('/freesense/captiveportal/lobby/auth_server')->item(0)->textContent = 'radius - aaa';
[$runtime, $native, $clock] = portalRuntime($doc, $radius);
portalCheck(portalRequest($runtime, $doc, $login)->status === 302, 'RADIUS accept');
[$session] = $runtime->sessions->sessions('lobby');
portalCheck((int)$session['session_timeout'] === 120 && (int)$session['bw_down'] === 4000 && $session['authmethod'] === 'radius', 'RADIUS attributes');
portalCheck(count($radius->sent) === 2 && $radius->sent[1][0] === 1813 && str_contains($radius->sent[1][1], (string)$session['sessionid'])
	&& str_contains($radius->sent[1][1], chr(40) . chr(6) . pack('N', 1)) && str_contains($radius->sent[1][1], chr(25) . chr(5) . 'abc'), 'Accounting-Start');
$clock->now += 121;
$runtime->pruner->prune($doc);
portalCheck($runtime->sessions->sessions('lobby') === [] && str_contains(end($radius->sent)[1], chr(40) . chr(6) . pack('N', 2))
	&& str_contains(end($radius->sent)[1], chr(49) . chr(6) . pack('N', SessionManager::CAUSE_TIMEOUT)), 'Accounting-Stop after the RADIUS timeout');

echo "Captive portal runtime: OK\n";
