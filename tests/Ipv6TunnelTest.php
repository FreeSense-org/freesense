<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Automatic\NeighborDiscovery;
use FreeSense\Network\Dhcp6\Dhcp6Lease;
use FreeSense\Network\Interfaces\Ipv6TunnelPrefix;
use FreeSense\Network\RouterAdvertisement\RouterAdvertisement;
use FreeSense\Network\Routing\RoutingLinks;
use FreeSense\Network\Interfaces\StfTunnel;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
require_once __DIR__ . '/FakeNetworkFacts.php';

function tun(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

// 1. The pinned arithmetic (1.2 interface_6rd_configure / generate_6rd_prefix / 6to4), worked by hand.
$rd = Ipv6TunnelPrefix::sixRd('2001:db8::/32', 0, '192.0.2.254', '198.51.100.7');
tun($rd->address === '2001:db8:c633:6407::' && $rd->prefixLength === 32 && $rd->relay6 === '2001:db8:c000:2fe::' && $rd->maxPrefixId() === 0
	&& $rd->lanAddress(0) === '2001:db8:c633:6407::1', '6rd whole IPv4: ' . json_encode([$rd->address, $rd->relay6, $rd->lanAddress(0)]));
$rd8 = Ipv6TunnelPrefix::sixRd('2001:db8::/32', 8, '192.0.2.254', '198.51.100.7');
tun($rd8->address === '2001:db8:3364:700::' && $rd8->maxPrefixId() === 255 && $rd8->lanAddress(5) === '2001:db8:3364:705::1', '6rd v4plen 8.');
$s4 = Ipv6TunnelPrefix::sixToFour('198.51.100.7');
tun($s4->address === '2002:c633:6407::' && $s4->prefixLength === 16 && $s4->relay6 === '2002:c058:6301::' && $s4->relay4 === '192.88.99.1'
	&& $s4->maxPrefixId() === 65535 && $s4->lanAddress(1) === '2002:c633:6407:1::1', '6to4.');
foreach ([fn() => Ipv6TunnelPrefix::sixRd('2001:db8::', 0, '192.0.2.1', '198.51.100.7'), fn() => Ipv6TunnelPrefix::sixRd('2001:db8::/48', 0, '192.0.2.1', '198.51.100.7'),
	fn() => Ipv6TunnelPrefix::sixRd('2001:db8::/32', 0, 'x', '198.51.100.7'), fn() => $rd8->lanAddress(256)] as $bad) {
	try { $bad(); throw new RuntimeException('Expected a refusal.'); } catch (InvalidArgumentException) {}
}

// 2. The runtime: a 6rd WAN with a tracking LAN, against a recorded ifconfig and route table and a command recorder.
$xml = '<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet>'
	. '<ipaddrv6>track6</ipaddrv6><track6-interface>wan</track6-interface><track6-prefix-id>5</track6-prefix-id></lan>'
	. '<wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr><ipaddrv6>6rd</ipaddrv6><prefix-6rd>2001:db8::/32</prefix-6rd><gateway-6rd>192.0.2.254</gateway-6rd>'
	. '<prefix-6rd-v4plen>8</prefix-6rd-v4plen></wan></interfaces></freesense>';
$doc = ConfigurationDocument::parse($xml);
$planned = StfTunnel::fromDocument($doc);
tun(count($planned) === 1 && $planned[0]['type'] === '6rd' && $planned[0]['trackers'][0]['prefixId'] === 5 && StfTunnel::deviceFor('wan') === 'wan_stf'
	&& StfTunnel::deviceFor('opt3') === 'opt3_stf', 'Saved tunnel.');
$stf = false;
$collector = IfconfigFixture::collector(static function () use (&$stf): string {
	return implode("\n", ['em0: flags=8843<UP,BROADCAST,RUNNING,MULTICAST> metric 0 mtu 1500', "\tether 52:54:00:00:00:01",
		'em1: flags=8843<UP,BROADCAST,RUNNING,MULTICAST> metric 0 mtu 1500', "\tether 52:54:00:00:00:02", "\tinet 198.51.100.7 netmask 0xffffff00 broadcast 198.51.100.255",
		...($stf ? ['wan_stf: flags=4041<UP,RUNNING,LINK2> metric 0 mtu 1480', "\tinet6 2001:db8:3364:700:: prefixlen 32"] : [])]);
});
$facts = new FakeNetworkFacts();
$facts->routes = ['inet' => [['destination' => '0.0.0.0', 'prefix' => 0, 'gateway' => '198.51.100.1', 'flags' => ['U', 'G', 'S'], 'interface' => 'em1']], 'inet6' => []];
$calls = [];
$command = static function (array $argv) use (&$calls, &$stf): CommandOutput {
	$calls[] = implode(' ', $argv);
	if ($argv === ['/sbin/ifconfig', 'stf0', 'name', 'wan_stf']) $stf = true;
	if ($argv === ['/sbin/ifconfig', 'wan_stf', 'destroy']) $stf = false;
	return new CommandOutput(0, $argv === ['/sbin/ifconfig', 'stf', 'create'] ? "stf0\n" : '');
};
$dir = sys_get_temp_dir() . '/fs-tun-' . getmypid();
try {
	$tunnel = new StfTunnel($command, $collector, $facts, $dir);
	tun($tunnel->apply($doc) === ['wan' => 'up'], 'Tunnel up.');
	$expected = ['/sbin/kldload -n if_stf', '/sbin/ifconfig stf create', '/sbin/ifconfig stf0 name wan_stf', '/sbin/ifconfig wan_stf link2',
		'/sbin/ifconfig wan_stf inet6 2001:db8:3364:700:: prefixlen 32', '/sbin/ifconfig wan_stf stfv4br 192.0.2.254', '/sbin/ifconfig wan_stf stfv4net 198.51.100.7/8',
		'/sbin/ifconfig wan_stf mtu 1480', '/sbin/ifconfig wan_stf up',
		'/sbin/route -n add -inet -host 192.0.2.254 198.51.100.1', '/sbin/ifconfig em0 inet6 2001:db8:3364:705::1 prefixlen 64 alias',
		'/sbin/route -n add -inet6 default 2001:db8:c000:2fe::'];
	tun($calls === $expected, "Commands:\n" . implode("\n", $calls));
	$state = $tunnel->state('wan');
	tun($state['router'] === '2001:db8:c000:2fe::' && $state['device'] === 'wan_stf' && $state['routes'] === true, 'Recorded state.');
	// Unchanged IPv4 address: nothing to do.
	$calls = [];
	$tunnel->apply($doc);
	tun($calls === [], 'An unchanged tunnel is left alone: ' . implode(', ', $calls));
	// The gateway list gets WAN_6RD (border relay through stf0) and the LAN tracks the 6rd WAN for advertisements and the firewall.
	$links = RoutingLinks::fromDocument($doc, new Dhcp6Lease($dir));
	tun(($links->defaults['wan6']['name'] ?? null) === 'WAN_6RD' && $links->defaults['wan6']['address'] === '2001:db8:c000:2fe::'
		&& $links->gateway($links->defaults['wan6'])['device'] === 'wan_stf', 'WAN_6RD gateway: ' . json_encode($links->defaults));
	$nd = NeighborDiscovery::fromDocument($doc);
	tun($nd?->dynamic() && ($nd->input()['tunnels'] ?? null) === [['device' => 'em1', 'type' => '6rd', 'relay' => '192.0.2.254']]
		&& str_contains($nd->render(), "pass in quick on em1 inet proto ipv6 from 192.0.2.254 to (em1)\n")
		&& str_contains($nd->render(), "pass out quick on em1 inet proto ipv6 from (em1) to 192.0.2.254\n"), "6rd permits:\n" . $nd->render());
	tun(NeighborDiscovery::fromInput($nd->input())->render() === $nd->render(), 'Journal replay with tunnels.');
	tun(RouterAdvertisement::trackedLan($doc) === 'em0', 'The LAN tracking the 6rd WAN advertises.');
	// A chosen other default: the tunnel adds no default route.
	$calls = [];
	$tunnel->down('wan');
	tun(in_array('/sbin/ifconfig em0 inet6 2001:db8:3364:705::1 delete', $calls, true) && in_array('/sbin/route -n delete -inet6 default 2001:db8:c000:2fe::', $calls, true)
		&& in_array('/sbin/ifconfig wan_stf destroy', $calls, true) && $tunnel->state('wan') === null, 'Down removes what it made.');
	$calls = [];
	$tunnel->apply($doc, 'Failover6');
	tun(!array_any($calls, static fn(string $c): bool => str_contains($c, 'default')), 'No default route with another choice.');
	// The role stops being 6rd: the tunnel is removed.
	$plain = ConfigurationDocument::parse(str_replace('<ipaddrv6>6rd</ipaddrv6>', '', $xml));
	$calls = [];
	tun($tunnel->apply($plain) === [] && in_array('/sbin/ifconfig wan_stf destroy', $calls, true), 'Removed when no longer 6rd.');
} finally {
	array_map('unlink', glob($dir . '/*') ?: []);
	@rmdir($dir);
}
// 2b. IPv6 rules of the WAN also match on its tunnel (1.2 `WAN = { em1 wan_stf }`); other roles are unchanged.
$ruled = ConfigurationDocument::parse(str_replace('</interfaces>', '</interfaces><firewall><rule id="' . str_repeat('d', 32)
	. '" enabled="true" action="pass" interface="wan" source="any" destination="any" family="inet6"/></firewall>', $xml));
$candidate = \FreeSense\Firewall\Activation\SavedCandidate::fromDocument($ruled);
tun(($candidate->input()['ingress']['wan']['tunnel'] ?? null) === 'wan_stf', 'Ingress tunnel: ' . json_encode($candidate->input()['ingress'] ?? null));
tun(preg_match('/^pass in quick on wan_stf inet6 /m', $candidate->text) === 1 && preg_match('/^pass in quick on em1 inet6 /m', $candidate->text) === 1
	&& preg_match('/^pass in quick on wan_stf inet /m', $candidate->text) === 0, "Tunnel rules:\n" . $candidate->text);
tun(\FreeSense\Firewall\Activation\SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $candidate->input())
	->text === $candidate->text, 'Journal replay with the tunnel.');
$noTunnel = ConfigurationDocument::parse(str_replace('<ipaddrv6>6rd</ipaddrv6>', '<ipaddrv6>dhcp6</ipaddrv6>', $ruled->saveXML()));
tun(!isset(\FreeSense\Firewall\Activation\SavedCandidate::fromDocument($noTunnel)->input()['ingress']['wan']['tunnel']), 'No tunnel key without 6rd/6to4 (goldens unchanged).');

// 3. A new WAN DHCP address re-applies the tunnels (1.2 rc.newwanip); the same address does not.
$followed = [];
$quiet = static function (): void {};
$record = static function (string $directory) use (&$followed): void { $followed[] = $directory; };
\FreeSense\Network\Interfaces\WanLeaseObserver::afterAddressChange('/nonexistent', null, '198.51.100.7', log: $quiet, tunnels: $record);
\FreeSense\Network\Interfaces\WanLeaseObserver::afterAddressChange('/nonexistent', '198.51.100.7', '198.51.100.7', log: $quiet, tunnels: $record);
\FreeSense\Network\Interfaces\WanLeaseObserver::afterAddressChange('/nonexistent', '198.51.100.7', '198.51.100.9', log: $quiet, tunnels: $record);
tun($followed === ['/nonexistent', '/nonexistent'], 'Tunnels follow a first or changed lease only: ' . json_encode($followed));
echo "6rd and 6to4 tunnel checks passed.\n";
