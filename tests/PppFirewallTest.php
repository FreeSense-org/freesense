<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\IngressLinks;
use FreeSense\Firewall\Automatic\PppServerPolicy;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Network\Ppp\PppLink;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

/*
 * D4 in the shared engine: the PPPoE Server and L2TP VPN rules tabs (pf groups `pppoe` and `l2tp`), automatic outbound NAT for the
 * server client ranges, pass rules on a PPPoE WAN (point-to-point, no reviewed gateway), plus the PPP link state helpers used by
 * Status > Interfaces, the routing followers and IPv6 over PPP. Written while tests were paused; not yet run.
 */
function expectPpp(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

$base = '<freesense format="2.0"><system><hostname>fw</hostname></system><interfaces>'
	. '<wan><enable/><if>pppoe0</if><ipaddr>pppoe</ipaddr><ipaddrv6>dhcp6</ipaddrv6><dhcp6usev4iface/></wan>'
	. '<lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<opt1><enable/><if>em2</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></opt1></interfaces>'
	. '<ppps><ppp><ptpid>0</ptpid><type>pppoe</type><if>pppoe0</if><ports>em0</ports><username>u</username><password>' . base64_encode('p') . '</password></ppp></ppps>'
	. '<nat><outbound><mode>automatic</mode></outbound></nat>'
	. '<gateways><gateway_item><interface>wan</interface><name>WAN_PPPOE</name><gateway>dynamic</gateway></gateway_item></gateways>'
	. '<staticroutes><route><network>203.0.113.0/24</network><gateway>WAN_PPPOE</gateway></route></staticroutes>';
$servers = '<pppoes><pppoe><mode>server</mode><interface>opt1</interface><remoteip>10.10.0.7</remoteip><pppoe_subnet>24</pppoe_subnet>'
	. '<localip>10.10.1.1</localip><n_pppoe_units>10</n_pppoe_units><pppoeid>1</pppoeid></pppoe></pppoes>'
	. '<l2tp><mode>server</mode><interface>wan</interface><remoteip>10.20.0.0</remoteip><l2tp_subnet>28</l2tp_subnet><localip>10.20.1.1</localip></l2tp>';

// Without a PPP server nothing changes: no tabs, no NAT lines (goldens without PPP servers stay as they are).
$plain = ConfigurationDocument::parse($base . '</freesense>');
$choices = IngressLinks::choices($plain);
expectPpp(!in_array('pppoe', $choices['ingressRoles'], true) && !in_array('l2tp', $choices['ingressRoles'], true), 'No PPP server, no PPP tabs.');
expectPpp(PppServerPolicy::fromDocument($plain) === null, 'No PPP server, no NAT.');

// A PPPoE WAN accepts pass rules: its peer is the only next hop (1.2 allowed them); no return gateway is recorded.
expectPpp(in_array('wan', $choices['ingressPassRoles']['inet'], true), 'Pass rules on a PPPoE WAN are offered.');
$context = IngressLinks::editContext($plain);
expectPpp($context['wan']['device'] === 'pppoe0' && $context['wan']['inet'] === null, 'The PPPoE WAN is a direct point-to-point link.');
expectPpp(IngressLinks::fromContext($context, [['action' => 'pass', 'interface' => 'wan', 'family' => 'inet']])->input === ['wan' => ['device' => 'pppoe0']],
	'A WAN pass rule binds the PPP device without a gateway.');
// A mismatched device (ipaddr pppoe on a plain port) is still refused.
$broken = ConfigurationDocument::parse(str_replace('<if>pppoe0</if><ipaddr>pppoe</ipaddr>', '<if>em0</if><ipaddr>pppoe</ipaddr>', $base) . '</freesense>');
expectPpp(IngressLinks::editContext($broken)['wan']['inet'] === false, 'A PPP type without its PPP device keeps pass rules unavailable.');
// The PPP device may be absent while the link is down: activation does not require it.
IngressLinks::fromContext($context, [['action' => 'pass', 'interface' => 'wan', 'family' => 'inet']])->requireDevices(['em1' => ['flags' => ['UP']]]);

// With the servers: both tabs, NAT for both client ranges (network of the range start), journal round trip.
$doc = ConfigurationDocument::parse($base . $servers . '</freesense>');
$choices = IngressLinks::choices($doc);
foreach (['pppoe', 'l2tp'] as $tab) {
	expectPpp(in_array($tab, $choices['ingressRoles'], true) && in_array($tab, $choices['ingressPassRoles']['inet'], true), "The $tab rules tab is offered.");
}
$nat = PppServerPolicy::fromDocument($doc);
expectPpp($nat?->input === ['device' => 'pppoe0', 'networks' => ['10.10.0.0/24', '10.20.0.0/28']], 'Server client ranges: ' . json_encode($nat?->input));
expectPpp(
	$nat
	->translation() === "nat on pppoe0 inet from 10.10.0.0/24 to any -> (pppoe0) port 1024:65535\nnat on pppoe0 inet from 10.20.0.0/28 to any -> (pppoe0) port 1024:65535\n",
	'NAT text.');
expectPpp(PppServerPolicy::fromInput($nat->input)->input === $nat->input, 'Journal round trip.');
foreach ([['device' => 'pppoe0', 'networks' => []], ['device' => 'pppoe0', 'networks' => ['10.10.0.1/24']], ['networks' => ['10.10.0.0/24'], 'device' => 'pppoe0'],
	['device' => 'pppoe0;', 'networks' => ['10.10.0.0/24']]] as $bad) {
	try {
		PppServerPolicy::fromInput($bad);
		throw new LogicException('Accepted ' . json_encode($bad));
	} catch (InvalidArgumentException) {
	}
}
$manual = ConfigurationDocument::parse(str_replace('<mode>automatic</mode>', '<mode>manual</mode>', $base) . $servers . '</freesense>');
expectPpp(PppServerPolicy::fromDocument($manual) === null, 'Manual outbound NAT adds nothing.');

// Rules on the tabs compile on the pf groups and re-render identically from the journal.
$fw = $doc->createElement('firewall');
foreach (['11111111111111111111111111111111' => 'pppoe', '22222222222222222222222222222222' => 'l2tp', '33333333333333333333333333333333' => 'wan'] as $id => $role) {
	$rule = $fw->appendChild($doc->createElement('rule'));
	foreach (['id' => $id, 'interface' => $role, 'action' => 'pass', 'enabled' => 'true', 'source' => 'any', 'destination' => 'any'] as $k => $v) {
		$rule->setAttribute($k, $v);
	}
}
$doc->documentElement->appendChild($fw);
$candidate = SavedCandidate::fromDocument($doc);
expectPpp(str_contains($candidate->text, ' on pppoe ') && str_contains($candidate->text, ' on l2tp ') && str_contains($candidate->text, ' on pppoe0 ')
	&& str_contains($candidate->text, 'nat on pppoe0 inet from 10.10.0.0/24') && isset($candidate->input()['ppp_servers']), 'Compiled PPP tabs and NAT: ' . $candidate->text);
expectPpp(SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $candidate->input())->text === $candidate->text, 'Journal re-render.');

// Followers: the WAN gateway and its static route are refreshed after an IPv4 link event; IPv6 over PPP re-applies the DHCPv6 client.
expectPpp(PppLink::routingFollowers($doc, 'pppoe0', 'inet') === ['gateways' => true, 'routes' => true, 'ipv6' => true], 'IPv4 followers.');
expectPpp(PppLink::routingFollowers($doc, 'pppoe0', 'inet6') === ['gateways' => false, 'routes' => false, 'ipv6' => true], 'IPv6 followers.');
expectPpp(PppLink::ipv6Device($doc, 'wan') === 'pppoe0' && PppLink::ipv6Device($doc, 'lan') === null, 'IPv6 runs on the PPP device with dhcp6usev4iface.');
$parent = ConfigurationDocument::parse(str_replace('<dhcp6usev4iface/>', '', $base) . '</freesense>');
expectPpp(PppLink::ipv6Device($parent, 'wan') === 'em0' && !PppLink::ipv6OverPpp($parent, 'wan'), 'Without it, IPv6 runs on the parent port.');

// Multi-WAN return path as 1.2: a WAN pass rule replies to the current PPP peer through the point-to-point device.
expectPpp(str_contains($candidate->text, 'pass in quick on pppoe0 reply-to pppoe0 '), 'PPP WAN pass rules carry reply-to pppoe0.');
expectPpp(!str_contains($candidate->text, 'on pppoe reply-to') && !str_contains($candidate->text, 'on l2tp reply-to'), 'Server tabs get no reply-to.');

// L2TP server sessions on an assigned l2tpsN interface refresh its gateways and routes (pinned vpn-linkup-l2tp-route).
$assigned = ConfigurationDocument::parse($base . $servers . '</freesense>');
$opt2 = $assigned->getElementsByTagName('interfaces')->item(0)->appendChild($assigned->createElement('opt2'));
$opt2->appendChild($assigned->createElement('if', 'l2tps0'));
$opt2->appendChild($assigned->createElement('enable'));
$gw = $assigned->getElementsByTagName('gateways')->item(0)->appendChild($assigned->createElement('gateway_item'));
$gw->appendChild($assigned->createElement('interface', 'opt2'));
$gw->appendChild($assigned->createElement('name', 'L2TP_SITE'));
expectPpp(\FreeSense\Vpn\PppServer\PppServers::sessionFollowers($assigned, 'l2tps', 'l2tps0') === ['gateways' => true, 'routes' => false, 'ipv6' => false]
	&& \FreeSense\Vpn\PppServer\PppServers::sessionFollowers($assigned, 'l2tps', 'l2tps9')['gateways'] === false
	&& \FreeSense\Vpn\PppServer\PppServers::sessionFollowers($assigned, 'poes', 'l2tps0')['gateways'] === false, 'L2TP session followers.');

// Status > Interfaces: uptime from the link state, cumulative from the uptime log.
$root = rtrim(sys_get_temp_dir(), '/') . '/ppp-uptime-' . bin2hex(random_bytes(6));
mkdir($root . '/var/run/freesense-ppp', 0700, true);
mkdir($root . '/var/db/freesense-ppp', 0700, true);
try {
	expectPpp(PppLink::uptime('pppoe0', $root, 1000)['state'] === 'down', 'No state, link down.');
	file_put_contents($root . '/var/run/freesense-ppp/pppoe0.json', json_encode(['local' => '100.64.0.2', 'remote' => '100.64.0.1', 'dns' => [], 'since' => 900]));
	file_put_contents($root . '/var/db/freesense-ppp/pppoe0.log', "2026.11.27-10:00:00 50\n2026.11.27-11:00:00 25\n");
	$up = PppLink::uptime('pppoe0', $root, 1000);
	expectPpp($up['state'] === 'up' && $up['uptime'] === 100 && $up['total'] === 175 && $up['remote'] === '100.64.0.1', 'Uptime: ' . json_encode($up));
	// The dynamic WAN gateway (1.2 WAN_PPPOE) is the PPP peer while the link is up; the monitor and route owners accept only that peer.
	$binding = \FreeSense\Network\Interfaces\InterfaceBinding::forRole($plain, 'wan');
	$dynamic = \FreeSense\Network\Routing\RoutingLinks::pppIpv4($plain, 'wan', $binding, new PppLink(root: $root));
	expectPpp($dynamic['gateway']['name'] === 'WAN_PPPOE' && $dynamic['gateway']['address'] === '100.64.0.1' && $dynamic['link']['device'] === 'pppoe0'
		&& $dynamic['link']['primary'] === '100.64.0.2' && $dynamic['link']['peer'] === '100.64.0.1', 'Dynamic PPP gateway: ' . json_encode($dynamic));
	expectPpp(\FreeSense\Network\Routing\RoutingLinks::pppIpv4($plain, 'lan', \FreeSense\Network\Interfaces\InterfaceBinding::forRole($plain, 'lan'),
		new PppLink(root: $root)) === null,
		'A static LAN has no PPP gateway.');
	unlink($root . '/var/run/freesense-ppp/pppoe0.json');
	expectPpp(\FreeSense\Network\Routing\RoutingLinks::pppIpv4($plain, 'wan', $binding, new PppLink(root: $root)) === null, 'No peer while the link is down.');
} finally {
	exec('rm -rf ' . escapeshellarg($root));
}
echo "PppFirewallTest passed\n";
