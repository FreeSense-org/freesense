<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\Servers\AuthServer;
use FreeSense\Auth\Servers\RadiusClient;
use FreeSense\Auth\Servers\RadiusTransport;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Automatic\OpenVpnPolicy;
use FreeSense\Vpn\OpenVpn\ClientRegistration;
use FreeSense\Vpn\OpenVpn\ClientSessions;
use FreeSense\Vpn\OpenVpn\ConfigWriter;
use FreeSense\Vpn\OpenVpn\InstanceContext;
use FreeSense\Vpn\OpenVpn\LinkNameServers;
use FreeSense\Vpn\OpenVpn\OpenVpnEntry;
use FreeSense\Vpn\OpenVpn\OpenVpnSection;
use FreeSense\Vpn\OpenVpn\RadiusAttributes;
use FreeSense\Vpn\OpenVpn\TunnelMath;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

/*
 * The client-side behaviour of 1.2 OpenVPN servers and clients (synthetic data): duplicate connection limit, RADIUS reply attributes
 * and per-user rules, DNS Resolver registration of connected clients, Pull DNS, the 6RD tunnel prefix and the RADIUS rule anchor.
 * Runs as root (private service directories).
 */
function expectSession(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
$root = sys_get_temp_dir() . '/ovpn-sessions-' . bin2hex(random_bytes(4));
mkdir($root, 0700);

// RADIUS reply attributes: Cisco-AVPair pushes and ACL rules (pinned parse_cisco_acl), Framed-IP.
$radius = new RadiusAttributes(['framed_ip' => '10.8.0.77', 'framed_mask' => '255.255.255.0', 'ciscoavpair' => [
	'ip:inacl#2=deny ip any any', 'ip:inacl#1=permit tcp any host 192.168.1.10 eq 443', 'ip:dns-servers=192.168.1.53 192.168.1.54',
	'ip:route=10.20.0.0 255.255.0.0', 'ip:inacl#3=permit ip 10.0.0.0 0.0.0.255 any', 'ip:route=bad"route', 'ip:inacl#x=permit ip any any']]);
expectSession($radius->pushed() === "push \"dhcp-option DNS 192.168.1.53\"\npush \"dhcp-option DNS 192.168.1.54\"\n"
	. "push \"route 10.20.0.0 255.255.0.0 vpn_gateway\"\nifconfig-push 10.8.0.77 255.255.255.0", 'RADIUS pushed options: ' . $radius->pushed());
expectSession($radius->rules('ovpns1') === "pass in quick on ovpns1 inet proto tcp from any to 192.168.1.10 port = 443  \n"
	. "block in quick on ovpns1 inet from any to any  \npass in quick on ovpns1 inet from 10.0.0.0/24 to any  \n", 'RADIUS ACL rules: ' . $radius->rules('ovpns1'));
expectSession(RadiusAttributes::rule('permit tcp host {clientip} any range 1000 2000', 'ovpns1', 'out', 'inet', '10.8.0.9')
	=== 'pass out quick on ovpns1 inet proto tcp from 10.8.0.9 to any port 1000:2000 ', 'Framed-IP source and port range.');
expectSession(RadiusAttributes::rule('permit tcp any any eq 70000', 'ovpns1', 'in', 'inet') === null && RadiusAttributes::wildcardPrefix('0.0.255.255') === 16,
	'Invalid ports refused; wildcard mask.');
expectSession((new RadiusAttributes(['framed_ip' => '10.8.0.10']))->pushed() === 'ifconfig-push 10.8.0.10 10.8.0.9', 'Framed-IP without a mask.');

// RadiusClient reads Framed-IP, Framed-IP-Netmask and Cisco-AVPair from an Access-Accept and sends the OpenVPN NAS attributes.
$secret = 'synthetic-radius-secret';
$transport = new class($secret) implements RadiusTransport {
	public string $sent = '';
	public function __construct(private string $secret) {}
	public function exchange(string $host, int $port, string $packet, int $timeout): ?string {
		$this->sent = $packet;
		$pair = 'ip:inacl#1=deny ip any any';
		$vsa = pack('N', 9) . chr(1) . chr(2 + strlen($pair)) . $pair;
		$attributes = chr(8) . chr(6) . inet_pton('10.8.0.20') . chr(9) . chr(6) . inet_pton('255.255.255.0') . chr(26) . chr(2 + strlen($vsa)) . $vsa;
		$header = chr(2) . $packet[1] . pack('n', 20 + strlen($attributes));
		return $header . md5($header . substr($packet, 4, 16) . $attributes . $this->secret, true) . $attributes;
	}
};
$reply = (new RadiusClient($transport))->authenticate(new AuthServer(
	['refid' => '65a1b2c3d4e71', 'name' => 'r', 'type' => 'radius', 'host' => '192.0.2.5', 'radius_secret' => $secret,
	'radius_protocol' => 'PAP', 'disable_radius_msg_auth' => '']), 'vpnuser', 'synthetic',
		['identifier' => 'openVPN', 'port' => '1194', 'port_type' => '5', 'calling_station' => '198.51.100.2:1194']);
expectSession($reply->accepted && $reply->attributes === ['framed_ip' => '10.8.0.20', 'framed_mask' => '255.255.255.0', 'ciscoavpair' => ['ip:inacl#1=deny ip any any']],
	'RADIUS reply attributes: ' . json_encode($reply->attributes));
expectSession(str_contains($transport->sent, chr(5) . chr(6) . pack('N', 1194)) && str_contains($transport->sent, chr(61) . chr(6) . pack('N', 5))
	&& str_contains($transport->sent, chr(31) . chr(19) . '198.51.100.2:1194') && str_contains($transport->sent, chr(32) . chr(9) . 'openVPN'), 'NAS attributes sent.');

// Duplicate connection limit and the RADIUS session hooks (pfctl recorded, not run).
$calls = [];
$sessions = new ClientSessions($root . '/sessions', static function (array $arguments) use (&$calls): int { $calls[] = $arguments; return 0; });
$server = new OpenVpnEntry('server', ['vpnid' => '1', 'mode' => 'server_tls_user', 'duplicate_cn' => '', 'connlimit' => '1']);
$env = ['username' => 'vpnuser', 'common_name' => 'vpnuser', 'trusted_ip' => '198.51.100.7', 'trusted_port' => '5000', 'dev' => 'ovpns1',
	'ifconfig_pool_remote_ip' => '10.8.0.2'];
$sessions->remember('server1', 'vpnuser', ['ciscoavpair' => ['ip:inacl#1=permit ip any host {clientip}', 'ip:dns-servers=192.168.1.53']]);
$config = $root . '/client-connect.conf';
touch($config);
expectSession($sessions->connect('server1', $server, $env, $config), 'The first session connects.');
expectSession(file_get_contents($config) === "push \"dhcp-option DNS 192.168.1.53\"\n\n", 'The RADIUS options were not pushed: ' . file_get_contents($config));
expectSession($calls === [['-a', 'openvpn/ovpns1_vpnuser_5000', '-f', $root . '/sessions/server1/anchor.vpnuser.5000']]
	&& file_get_contents($root . '/sessions/server1/anchor.vpnuser.5000') === "pass in quick on ovpns1 inet from any to 10.8.0.2  \n", 'Anchor rules: ' . json_encode($calls));
expectSession(!$sessions->connect('server1', $server, ['trusted_port' => '5001'] + $env, $config), 'The connection limit of 1 refuses a second session.');
$calls = [];
$sessions->disconnect('server1', $env);
expectSession($calls === [['-a', 'openvpn/ovpns1_vpnuser_5000', '-F', 'rules'], ['-k', '10.8.0.2'], ['-K', '10.8.0.2']], 'Disconnect flush: ' . json_encode($calls));
expectSession($sessions->connect('server1', $server, ['trusted_port' => '5001'] + $env, $config), 'After the disconnect the user connects again.');
$unlimited = new OpenVpnEntry('server', ['vpnid' => '1', 'mode' => 'server_tls_user', 'connlimit' => '1']);
expectSession($sessions->connect('server1', $unlimited, ['trusted_port' => '5002'] + $env, $config), 'Without Duplicate connection the limit does not apply.');
expectSession(!$sessions->connect('server1', $server, ['username' => '../x'] + $env, $config), 'An unsafe user name is refused.');

// DNS Resolver registration of connected clients (learn-address), into the include and the running resolver.
$control = [];
$registration = new ClientRegistration($root . '/dns', $root . '/missing.conf', static function (array $arguments) use (&$control): void { $control[] = $arguments; });
$registration->learn('add', '10.8.0.2', 'alice', 'vpn.example');
expectSession($control === [['local_data', 'alice.vpn.example A 10.8.0.2'], ['local_data', 'alice A 10.8.0.2'], ['local_data', '2.0.8.10.in-addr.arpa. PTR alice.vpn.example']],
	'learn-address add: ' . json_encode($control));
expectSession(str_contains(file_get_contents($root . '/dns/clients.conf'), "local-data-ptr: \"10.8.0.2 alice.vpn.example\""), 'Include written.');
$control = [];
$registration->learn('update', '10.8.0.3', 'alice', 'vpn.example');
expectSession(in_array(['local_data_remove', 'alice.vpn.example'], $control, true) && in_array(['local_data', 'alice A 10.8.0.3'], $control, true)
	&& !str_contains(file_get_contents($root . '/dns/clients.conf'), '10.8.0.2'), 'A new address replaces the old one.');
$control = [];
$registration->learn('delete', '10.8.0.3', '', 'vpn.example');
expectSession(count($control) === 3 && file_get_contents($root . '/dns/clients.conf') === "server:\n", 'learn-address delete.');
try {
	$registration->learn('add', '10.8.0.4', 'bad"name', 'vpn.example');
	throw new LogicException('An unsafe common name was registered.');
} catch (InvalidArgumentException) {
}
$doc = ConfigurationDocument::parse('<freesense format="2.0"><system><domain>lab.example</domain></system><unbound><enable/><regovpnclients/></unbound>'
	. '<openvpn><openvpn-server><vpnid>1</vpnid><mode>server_tls</mode><dev_mode>tun</dev_mode></openvpn-server></openvpn></freesense>');
$entry = (new OpenVpnSection($doc))->find('server', 1);
expectSession(ClientRegistration::wanted($doc) && ClientRegistration::domain($doc, $entry) === 'lab.example', 'Registration wanted with the system domain.');
$text = (new ConfigWriter())->render($entry, new InstanceContext('server1', learnDomain: 'lab.example'));
expectSession(str_contains($text, "learn-address \"/usr/local/sbin/freesense-openvpn learn-address lab.example\"\n")
	&& str_contains($text, "client-connect \"/usr/local/sbin/freesense-openvpn client-connect server1\"\n"), 'learn-address and client-connect lines.');

// Pull DNS: the pushed DNS servers and domains into the 1.2 nameserver files.
$names = new LinkNameServers($root . '/etc');
mkdir($root . '/etc', 0755);
expectSession($names->up('ovpnc2', ['foreign_option_1' => 'dhcp-option DNS 192.168.50.53', 'foreign_option_2' => 'dhcp-option DNS6 2001:db8::53',
	'foreign_option_3' => 'dhcp-option DOMAIN branch.example', 'foreign_option_4' => 'dhcp-option DNS not-an-ip',
		'foreign_option_6' => 'dhcp-option DNS 192.0.2.99']), 'Pull DNS wrote files.');
expectSession(file_get_contents($root . '/etc/nameserver_ovpnc2') === "192.168.50.53\n" && file_get_contents($root . '/etc/nameserver_v6ovpnc2') === "2001:db8::53\n"
	&& file_get_contents($root . '/etc/searchdomain_ovpnc2') === "branch.example\n", 'Pull DNS files (the list stops at the first gap).');
expectSession(!$names->up('ovpnc2', ['foreign_option_1' => 'dhcp-option DNS 192.168.50.53', 'foreign_option_2' => 'dhcp-option DNS6 2001:db8::53',
	'foreign_option_3' => 'dhcp-option DOMAIN branch.example']) && $names->down('ovpnc2') && !is_file($root . '/etc/nameserver_ovpnc2'), 'Unchanged, then removed.');

// The 6RD tunnel prefix of a track6 server (pinned generate_6rd_prefix).
expectSession(TunnelMath::sixRdPrefix('2001:db8::/32', '192.0.2.10', 0, '0') === '2001:db8:c000:20a::', '6RD /64 without prefix ID bits.');
expectSession(TunnelMath::sixRdPrefix('2001:db8::/32', '192.0.2.10', 8, '1') === '2001:db8:2:a01::', '6RD /64 with a prefix ID.');
$track = new OpenVpnEntry('server', ['vpnid' => '5', 'mode' => 'server_tls', 'tunnel_networkv6_type' => 'track6', 'tunnel_network' => '10.30.0.0/24']);
expectSession(str_contains((new ConfigWriter())->render($track, new InstanceContext('server5', track6Prefix: '2001:db8:2:a01::')),
	"server-ipv6 2001:db8:2:a01::/64\n"), 'track6 server-ipv6.');

// The RADIUS anchor of the confirmed policy.
$doc = ConfigurationDocument::parse('<freesense format="2.0"><system><authserver><type>radius</type><name>Corp RADIUS</name></authserver></system>'
	. '<interfaces><wan><enable/><if>em0</if></wan></interfaces><openvpn><openvpn-server><vpnid>1</vpnid><mode>server_tls_user</mode>'
	. '<authmode>Local Database,Corp RADIUS</authmode></openvpn-server></openvpn></freesense>');
$policy = OpenVpnPolicy::fromDocument($doc);
expectSession($policy !== null && $policy->input === ['anchor' => true] && $policy->filter() === "anchor \"openvpn/*\"\n" && $policy->translation() === '',
	'RADIUS anchor policy: ' . json_encode($policy?->input));
expectSession(OpenVpnPolicy::fromInput(['anchor' => true])->input === ['anchor' => true], 'Anchor journal round trip.');

exec('rm -rf ' . escapeshellarg($root));
echo "OpenVpnSessionsTest passed\n";
