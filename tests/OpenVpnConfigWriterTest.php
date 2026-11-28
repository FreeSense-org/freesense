<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Vpn\OpenVpn\ConfigWriter;
use FreeSense\Vpn\OpenVpn\InstanceContext;
use FreeSense\Vpn\OpenVpn\OpenVpnSection;
use FreeSense\Vpn\OpenVpn\OverrideWriter;
use FreeSense\Vpn\OpenVpn\TunnelMath;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

/* The configuration writer against the directive order and values of the pinned 1.2 openvpn_reconfigure() (synthetic data). */
function expectOvpn(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function sameText(string $expected, string $actual, string $what): void {
	if ($expected !== $actual) {
		$e = explode("\n", $expected);
		$a = explode("\n", $actual);
		foreach ($e as $i => $line) {
			if (($a[$i] ?? null) !== $line) {
				throw new RuntimeException("$what differs at line " . ($i + 1) . ': expected [' . $line . '] got [' . ($a[$i] ?? '(end)') . ']');
			}
		}
		throw new RuntimeException("$what has extra lines: " . implode(' | ', array_slice($a, count($e))));
	}
}

$xml = file_get_contents(__DIR__ . '/fixtures/openvpn/openvpn-1.2.xml');
$doc = ConfigurationDocument::parse($xml);
$section = new OpenVpnSection($doc);
$servers = $section->entries('server');
$clients = $section->entries('client');
$overrides = $section->entries('csc');
expectOvpn(count($servers) === 2 && count($clients) === 1 && count($overrides) === 2, 'The pinned openvpn section was not read.');
$writer = new ConfigWriter();

$remote = $servers[0];
expectOvpn($remote->device() === 'ovpns1' && $remote->instance() === 'server1' && $remote->isTlsServer(), 'Wrong server identity.');
$context = new InstanceContext('server1', localIpv4: '198.51.100.2', dhFile: '/var/etc/openvpn/dh-parameters.2048', hasCertificate: true);
sameText(<<<'TXT'
dev ovpns1
verb 1
dev-type tun
dev-node /dev/tun1
script-security 3
keepalive 10 60
ping-timer-rem
persist-tun
persist-key
proto udp4
auth SHA256
up "/usr/local/libexec/freesense-openvpn-link up"
down "/usr/local/libexec/freesense-openvpn-link down"
client-connect "/usr/local/sbin/freesense-openvpn client-connect server1"
client-disconnect "/usr/local/sbin/freesense-openvpn client-disconnect server1"
local 198.51.100.2
tls-server
server 10.8.0.0 255.255.255.0
client-config-dir /var/etc/openvpn/server1/csc
username-as-common-name
plugin /usr/local/lib/openvpn/plugins/openvpn-plugin-auth-script.so /usr/local/sbin/freesense-openvpn auth server1
tls-verify "/usr/local/sbin/freesense-openvpn tls-verify server1 1"
lport 1194
management /var/etc/openvpn/server1/sock unix
push "route 192.168.1.0 255.255.255.0"
push "dhcp-option DOMAIN vpn.example"
push "dhcp-option DNS 192.168.1.1"
push "dhcp-option DNS6 2001:db8::53"
remote-cert-tls client
ca /var/etc/openvpn/server1/ca.pem
cert /var/etc/openvpn/server1/cert
key /var/etc/openvpn/server1/key
dh /var/etc/openvpn/dh-parameters.2048
tls-auth /var/etc/openvpn/server1/tls-auth 0
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC
data-ciphers-fallback AES-256-CBC
allow-compression no
topology subnet
explicit-exit-notify 1
inactive 300

TXT, $writer->render($remote, $context), 'Remote access server');

$client = $clients[0];
$clientContext = new InstanceContext('client2', localIpv4: '198.51.100.2', hasCertificate: true, hasCrl: true);
sameText(<<<'TXT'
dev ovpnc2
verb 3
dev-type tun
dev-node /dev/tun2
script-security 3
keepalive 10 60
ping-timer-rem
persist-tun
persist-key
proto udp4
auth SHA256
up "/usr/local/libexec/freesense-openvpn-link up"
down "/usr/local/libexec/freesense-openvpn-link down"
local 198.51.100.2
tls-client
lport 0
management /var/etc/openvpn/client2/sock unix
remote 203.0.113.9 1194 udp4
ifconfig 10.9.0.2 10.9.0.1
remote-cert-tls server
route 192.168.50.0 255.255.255.0
ca /var/etc/openvpn/client2/ca.pem
crl-verify /var/etc/openvpn/client2/crl.pem
cert /var/etc/openvpn/client2/cert
key /var/etc/openvpn/client2/key
tls-auth /var/etc/openvpn/client2/tls-auth 1
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC
data-ciphers-fallback AES-256-CBC
allow-compression no
resolv-retry infinite

TXT, $writer->render($client, $clientContext), 'Site-to-site client');

// Peer to peer shared key server on TCP with every interface, an alias for the remote network and custom options.
$shared = $servers[1];
$sharedContext = new InstanceContext('server3', aliases: ['branch_nets' => ['192.168.60.0/24', '2001:db8:60::/64', '192.168.61.0/24']]);
sameText(<<<'TXT'
dev ovpns3
verb 1
dev-type tun
dev-node /dev/tun3
script-security 3
ping 15
ping-restart 120
ping-timer-rem
persist-tun
persist-key
proto tcp-server
auth SHA256
up "/usr/local/libexec/freesense-openvpn-link up"
down "/usr/local/libexec/freesense-openvpn-link down"
multihome
ifconfig 10.10.0.1 10.10.0.2
lport 1195
management /var/etc/openvpn/server3/sock unix
route 192.168.60.0 255.255.255.0
route 192.168.61.0 255.255.255.0
secret /var/etc/openvpn/server3/secret
allow-deprecated-insecure-static-crypto
cipher AES-256-CBC
allow-compression asym
compress lz4-v2
passtos
mssfix 1400
fragment 1300

TXT, $writer->render($shared, $sharedContext), 'Shared key server');

// Client specific overrides: one for every TLS server with a fixed address, one reset with automatic gateway.
$files = (new OverrideWriter())->render($overrides[0], $servers);
expectOvpn(array_keys($files) === [1], 'An override applies only to TLS servers.');
sameText(<<<'TXT'
push "route 192.168.2.0 255.255.255.0"
iroute 192.168.77.0 255.255.255.0
push "dhcp-option DNS 192.168.1.53"
ifconfig-push 10.8.0.50 255.255.255.0

TXT, $files[1], 'Override with fixed address');
$reset = (new OverrideWriter())->render($overrides[1], $servers);
sameText(<<<'TXT'
disable
push-reset
push "topology subnet"
push "route-gateway 10.8.0.1"

TXT, $reset[1], 'Blocked override with reset options');
expectOvpn(OverrideWriter::fileName('../etc/passwd') === 'passwd' && OverrideWriter::fileName('..') === null, 'Override file names escape the directory.');

// Pinned arithmetic.
expectOvpn(TunnelMath::ipv4Pair('10.0.0.0', 31) === ['10.0.0.0', '10.0.0.1'] && TunnelMath::ipv4Pair('10.0.0.4', 30) === ['10.0.0.5', '10.0.0.6'], 'IPv4 pair.');
expectOvpn(TunnelMath::ipv6Pair('2001:db8::', 64) === ['2001:db8::1', '2001:db8::2'] && TunnelMath::fix('10.8.0.9/24') === '10.8.0.0/24', 'IPv6 pair or network fix.');
expectOvpn(TunnelMath::after('10.0.0.255') === '10.0.1.0' && TunnelMath::netmask(30) === '255.255.255.252', 'Address step or mask.');
echo "OpenVpnConfigWriterTest passed\n";
