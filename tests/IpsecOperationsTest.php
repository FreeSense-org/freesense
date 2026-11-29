<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\Accounts\BcryptHasher;
use FreeSense\Auth\Servers\AuthServers;
use FreeSense\Auth\Servers\ConfiguredCaRefids;
use FreeSense\Auth\Servers\ExternalAuthenticator;
use FreeSense\System\PrivateServiceState;
use FreeSense\Vpn\Ipsec\IpsecEndpoints;
use FreeSense\Vpn\Ipsec\IpsecMonitor;
use FreeSense\Vpn\Ipsec\IpsecSection;
use FreeSense\Vpn\Ipsec\IpsecService;
use FreeSense\Vpn\Ipsec\NativeIpsecHost;
use FreeSense\Vpn\Ipsec\SetkeyDump;
use FreeSense\Vpn\Ipsec\ViciClient;
use FreeSense\Vpn\Ipsec\XauthAuthenticator;
use FreeSense\Network\Interfaces\InterfaceSnapshot;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/FakeIpsecHost.php';

/* The second D6 batch: Xauth user check, keep-alive ping hosts and keep alive, host-name peer re-resolution, SA delete and phase 1
 * endpoints on virtual IPs and gateway groups. Synthetic data only. */
function opsCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

$fixture = static function (string $extra = '', string $ipsecExtra = ''): DOMDocument {
	$xml = (string)file_get_contents(__DIR__ . '/fixtures/ipsec/config-1.2-ipsec.xml');
	$xml = str_replace('<freesense format="2.0">', '<freesense format="2.0"><interfaces><wan><enable/><if>vtnet0</if><descr>WAN</descr><ipaddr>192.0.2.1</ipaddr>'
		. '<subnet>24</subnet><upstream4>192.0.2.254</upstream4></wan><lan><enable/><if>vtnet1</if><descr>LAN</descr><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan>'
		. '<opt1><enable/><if>vtnet2</if><descr>WAN2</descr><ipaddr>203.0.113.1</ipaddr><subnet>24</subnet></opt1></interfaces>' . $extra, $xml);
	$xml = str_replace('<uniqueids>keep</uniqueids>', '<uniqueids>keep</uniqueids>' . $ipsecExtra, $xml);
	$doc = new DOMDocument();
	$doc->preserveWhiteSpace = false;
	$doc->loadXML($xml);
	return $doc;
};

/* Xauth: local user with the dial-in privilege, wrong password, missing privilege, group restriction, unconfigured source. */
$hash = password_hash('xauth-test-password', PASSWORD_BCRYPT);
$users = '<user><name>dana</name><uid>2001</uid><scope>user</scope><bcrypt-hash>' . $hash . '</bcrypt-hash><priv>user-ipsec-xauth-dialin</priv></user>'
	. '<user><name>erik</name><uid>2002</uid><scope>user</scope><bcrypt-hash>' . $hash . '</bcrypt-hash></user>'
	. '<group><name>vpnusers</name><gid>2100</gid><scope>local</scope><member>2001</member></group>';
$doc = $fixture();
/* The fixture already has the one <system> section (the 1.2 IPsec users); a second one would make every local user unresolvable. */
$systemUsers = $doc->createDocumentFragment();
$systemUsers->appendXML($users);
$doc->getElementsByTagName('system')->item(0)->appendChild($systemUsers);
$client = $doc->getElementsByTagName('client')->item(0);
$client->getElementsByTagName('user_source')->item(0)->textContent = 'Local Database';
$lines = [];
$xauth = new XauthAuthenticator(new BcryptHasher(), new AuthServers(new ConfiguredCaRefids()), ExternalAuthenticator::standard(),
	static function (string $line) use (&$lines): void {
	$lines[] = $line;
});
opsCheck($xauth->authenticate($doc, 'dana', 'xauth-test-password', 'Local Database', time()), 'A local user with the dial-in privilege was refused.');
opsCheck(!$xauth->authenticate($doc, 'dana', 'wrong', 'Local Database', time()), 'A wrong password was accepted.');
opsCheck(!$xauth->authenticate($doc, 'erik', 'xauth-test-password', 'Local Database', time()), 'A user without the dial-in privilege was accepted.');
opsCheck(!$xauth->authenticate($doc, 'dana', 'xauth-test-password', 'Other Server', time()), 'A source that is not configured for mobile clients was used.');
opsCheck(!$xauth->authenticate($doc, 'dana;id', 'x', 'Local Database', time()), 'An unsafe user name was accepted.');
$client->getElementsByTagName('group_source')->item(0)->textContent = 'enabled';
$client->appendChild($doc->createElement('auth_groups', 'admins'));
opsCheck(!$xauth->authenticate($doc, 'dana', 'xauth-test-password', 'Local Database', time()), 'Group Authentication did not restrict the user.');
$client->getElementsByTagName('auth_groups')->item(0)->textContent = 'vpnusers';
opsCheck($xauth->authenticate($doc, 'dana', 'xauth-test-password', 'Local Database', time()), 'A member of the selected group was refused.');
opsCheck(!str_contains(implode("\n", $lines), 'xauth-test-password'), 'The password reached the log.');

/* Ping hosts and keep alive targets (pure parts of IpsecMonitor). */
$doc = $fixture();
$ipsec = new IpsecSection($doc);
$host = new FakeIpsecHost();
$dir = sys_get_temp_dir() . '/fs20-ipsec-ops-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	$runs = [];
	$monitor = new IpsecMonitor($dir, new IpsecService(new PrivateServiceState($dir)), new ViciClient($dir . '/none.vici'),
		static function (array $argv) use (&$runs): int { $runs[] = $argv; return 0; },
		static function (DOMDocument $d) use (&$reconfigured): array { $reconfigured = true; return []; });
	opsCheck($monitor->pingTargets($ipsec, $host) === [['source' => '192.168.1.1', 'target' => '10.20.0.1']], 'Ping targets differ from ipsec_setup_gwifs().');
	$monitor->ping($ipsec, $host);
	opsCheck($runs === [['/sbin/ping', '-4', '-c', '3', '-S', '192.168.1.1', '10.20.0.1']], 'The ping command is wrong.');
	opsCheck($monitor->pingTargets($ipsec, new FakeIpsecHost(backup: ['wan'])) === [], 'A CARP backup endpoint was pinged.');
	foreach ($doc->getElementsByTagName('phase2') as $p2) {
		if ($p2->getElementsByTagName('uniqid')->item(0)->textContent === '5f1a00000003') {
			$p2->getElementsByTagName('keepalive')->item(0)->textContent = 'enabled';
		}
	}
	opsCheck($monitor->keepaliveConnections(new IpsecSection($doc), $host) === ['con2_3'], 'Keep alive connections differ from ipsec_keepalive.php.');

	/* Host-name peers: the first answer is remembered, a changed answer reconfigures IPsec. */
	$reconfigured = false;
	opsCheck($monitor->resolve($doc, $ipsec, $host) === [] && $reconfigured === false, 'The first resolution reconfigured IPsec.');
	opsCheck($monitor->resolve($doc, $ipsec, $host) === [] && $reconfigured === false, 'An unchanged answer reconfigured IPsec.');
	$moved = new FakeIpsecHost(names: ['peer.example.test' => '198.51.100.21']);
	opsCheck(count($monitor->resolve($doc, $ipsec, $moved)) === 1 && $reconfigured === true, 'A changed peer address did not reconfigure IPsec.');
} finally {
	exec('rm -rf ' . escapeshellarg($dir));
}

/* SA delete: only listed address pairs, known protocols and hex SPIs reach setkey. */
opsCheck(SetkeyDump::deleteCommand('192.0.2.1', '198.51.100.2[4500]', 'ESP', 'ce33e4bc') === "delete 192.0.2.1 198.51.100.2[4500] esp 0xce33e4bc ;\n", 'Delete command differs.');
foreach ([['192.0.2.1;flush', '198.51.100.2', 'esp', '0x1'], ['192.0.2.1', '198.51.100.2', 'gre', '0x1'], ['192.0.2.1', '198.51.100.2', 'esp', '0x1;spdflush'],
	['host', '198.51.100.2', 'esp', '0x1'], ['192.0.2.1', '198.51.100.2', 'esp', '0x123456789']] as [$s, $d, $p, $spi]) {
	try {
		SetkeyDump::deleteCommand($s, $d, $p, $spi);
		throw new RuntimeException('An unsafe SA delete was accepted.');
	} catch (InvalidArgumentException) {}
}

/* Phase 1 endpoints on a virtual IP and a gateway group (1.2 ipsec_p1_interface_list()). */
$vipId = str_repeat('ab', 16);
$groupId = str_repeat('cd', 16);
$gwId = str_repeat('ef', 16);
/* Element names as the 2.0 owners read them: Network/VirtualIp/VirtualIps (the 1.2 virtualip/vip), Network/Routing/StaticRouting
 * (static_routing/gateway with enabled 1|0) and Network/Gateways/GatewayGroups (gateway_groups/group with member entries). */
$doc = $fixture('<virtualip><vip><mode>ipalias</mode><interface>wan</interface><uniqid>' . $vipId . '</uniqid><descr>VPN VIP</descr><type>single</type>'
	. '<subnet_bits>32</subnet_bits><subnet>192.0.2.50</subnet></vip></virtualip>'
	. '<static_routing><gateway><id>' . $gwId . '</id><enabled>1</enabled><name>WAN2GW</name><role>opt1</role><address>203.0.113.254</address></gateway></static_routing>'
	. '<gateway_groups><group><id>' . $groupId . '</id><name>MultiWAN</name><trigger>down</trigger><member><gateway>' . $gwId . '</gateway><tier>1</tier></member>'
	. '<member><gateway>wan4</gateway><tier>2</tier></member></group></gateway_groups>');
$endpoints = new IpsecEndpoints($doc);
$choices = $endpoints->choices();
opsCheck(isset($choices['wan'], $choices['_vip' . $vipId]) && $choices['_vip' . $vipId] === '192.0.2.50 (VPN VIP)', 'The virtual IP is not offered like 1.2.');
opsCheck($endpoints->resolve('_vip' . $vipId) === ['role' => 'wan', 'address' => '192.0.2.50', 'gateway' => ''], 'A virtual IP endpoint does not resolve to its address.');
$native = new NativeIpsecHost($doc, InterfaceSnapshot::fromRows([]));
opsCheck($native->address('_vip' . $vipId, 'inet') === '192.0.2.50' && $native->address('_vip' . $vipId, 'inet6') === '' && $native->device('_vip' . $vipId) === 'vtnet0',
	'The host facts of a virtual IP endpoint are wrong.');
opsCheck(($choices['MultiWAN'] ?? null) === 'GW Group MultiWAN', 'The gateway group is not offered like 1.2.');
opsCheck($endpoints->resolve('MultiWAN') === ['role' => 'opt1', 'address' => '', 'gateway' => $gwId] && $native->address('MultiWAN', 'inet') === '203.0.113.1'
	&& $endpoints->nextHop('MultiWAN', 'inet') === '203.0.113.254' && $endpoints->roles('MultiWAN') === ['opt1', 'wan'],
	'Without a monitor decision a gateway group endpoint does not use its first-tier member.');

/* Failover: the monitor's decision selects the live member (get_failover_interface()). */
$live = \FreeSense\Vpn\Ipsec\IpsecFailover::fromDecisions([$groupId => ['state' => 'available', 'tier' => 2, 'members' => ['wan4'],
	'paths' => ['wan4' => ['device' => 'vtnet0', 'gateway' => '192.0.2.254', 'source' => 'static', 'local_address' => '192.0.2.1']]]], [$groupId => 'MultiWAN'], ['MultiWAN']);
opsCheck($live === ['MultiWAN' => ['gateway' => 'wan4', 'next_hop' => '192.0.2.254', 'local_address' => '192.0.2.1']], 'The monitor decision is not mapped to the live member.');
opsCheck(\FreeSense\Vpn\Ipsec\IpsecFailover::fromDecisions([$groupId => ['state' => 'unavailable', 'members' => []]], [$groupId => 'MultiWAN'], ['MultiWAN']) === [],
	'An unavailable group produced a live member.');
$failover = new IpsecEndpoints($doc, ['MultiWAN' => ['gateway' => 'wan4', 'next_hop' => '192.0.2.254', 'local_address' => '192.0.2.1']]);
opsCheck($failover->resolve('MultiWAN') === ['role' => 'wan', 'address' => '', 'gateway' => 'wan4'] && $failover->nextHop('MultiWAN', 'inet') === '192.0.2.254',
	'The live member is not used after a failover.');

/* Peer host routes (ipsec_setup_routes()): via the endpoint next hop unless the peer is on the interface network. */
$p1 = $doc->getElementsByTagName('phase1')->item(0);
$p1->getElementsByTagName('interface')->item(0)->textContent = 'MultiWAN';
$ipsec = new IpsecSection($doc);
$hostFacts = new NativeIpsecHost($doc, InterfaceSnapshot::fromRows([]));
$scan = new \FreeSense\Vpn\Ipsec\GatewayScan($ipsec, $hostFacts);
$plan = \FreeSense\Vpn\Ipsec\IpsecRoutes::plan($ipsec, $scan, $hostFacts);
opsCheck(($plan['198.51.100.2'] ?? null) === '203.0.113.254', 'No host route to the peer through the gateway group member: ' . json_encode($plan));
$routeDir = sys_get_temp_dir() . '/fs20-ipsec-routes-' . bin2hex(random_bytes(6));
mkdir($routeDir, 0700);
try {
	$calls = [];
	$routes = new \FreeSense\Vpn\Ipsec\IpsecRoutes($routeDir, static function (array $argv) use (&$calls): int { $calls[] = $argv; return 1; });
	$routes->apply(['198.51.100.2' => '203.0.113.254']);
	opsCheck($calls === [['/sbin/route', '-n', 'change', '-inet', '-host', '198.51.100.2', '203.0.113.254'],
		['/sbin/route', '-n', 'add', '-inet', '-host', '198.51.100.2', '203.0.113.254']],
		'The route was not changed or added: ' . json_encode($calls));
	$calls = [];
	$routes->apply(['198.51.100.2' => '203.0.113.254']);
	opsCheck($calls === [], 'An unchanged route was rewritten.');
	$routes->apply([]);
	opsCheck($calls === [['/sbin/route', '-n', 'delete', '-inet', '-host', '198.51.100.2']], 'A route no longer planned was not removed.');
} finally {
	exec('rm -rf ' . escapeshellarg($routeDir));
}

/* Firewall: a gateway group endpoint gets IKE/ESP permits on every member interface, so a failover needs no new firewall policy. */
$policy = \FreeSense\Firewall\Automatic\IpsecPolicy::fromDocument($doc);
opsCheck($policy !== null && str_contains($policy->filter(), 'pass in on vtnet2 proto udp from 198.51.100.2 to (self) port = 500'),
	'The gateway group member interface has no IKE permit.');

echo "Xauth user check, ping hosts, keep alive, peer re-resolution, SA delete and virtual IP / gateway group endpoints passed.\n";
