<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

// The firewall additions of the 2026-11 capabilities, checked by the native FreeBSD PF parser (pfctl -n, nothing is loaded):
// OpenVPN (rules tab, automatic NAT, vpns negate), IPsec (permits, enc0 tab, NAT/BINAT, mobile pool NAT), PPPoE/L2TP servers
// (rules tabs, NAT) on a PPPoE WAN, a 6rd WAN (wan_stf grouping), a Proxy ARP virtual IP, sshguard login protection, and
// OpenVPN plus IPsec together.

use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Activation\FsFilterRuntime;
use FreeSense\Firewall\Activation\FsFilterSyntax;
use FreeSense\Firewall\Activation\SavedCandidate;

require dirname(__DIR__, 2) . '/src/usr/local/FreeSense/autoload.php';

if (PHP_OS !== 'FreeBSD' || !is_executable('/sbin/pfctl')) {
	throw new RuntimeException('The native FreeBSD PF parser is required.');
}

$fixtures = dirname(__DIR__) . '/fixtures';
$rule = static fn(string $id, string $role, string $family = 'inet'): string => '<rule id="' . str_repeat($id, 32) . '" enabled="true" action="pass" interface="'
	. $role . '" source="any" destination="any" family="' . $family . '"/>';
$withRules = static fn(string $xml, string $rules): string => str_replace('</freesense>', '<firewall>' . $rules . '</firewall></freesense>', $xml);

$openvpn = str_replace('<openvpn>', '<nat><outbound><mode>automatic</mode></outbound></nat><openvpn>', (string)file_get_contents("$fixtures/openvpn/openvpn-1.2.xml"));
$ipsec = str_replace('<freesense format="2.0">', '<freesense format="2.0"><interfaces><wan><enable/><if>vtnet0</if><descr>WAN</descr><ipaddr>192.0.2.1</ipaddr>'
	. '<subnet>24</subnet></wan><lan><enable/><if>vtnet1</if><descr>LAN</descr><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan></interfaces>',
	(string)file_get_contents("$fixtures/ipsec/config-1.2-ipsec.xml"));
if (preg_match('~<ipsec>.*</ipsec>~s', $ipsec, $section) !== 1) {
	throw new RuntimeException('The IPsec fixture has no ipsec section.');
}
$ppp = '<freesense format="2.0"><system><hostname>fw</hostname></system><interfaces>'
	. '<wan><enable/><if>pppoe0</if><ipaddr>pppoe</ipaddr></wan>'
	. '<lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<opt1><enable/><if>em2</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></opt1></interfaces>'
	. '<ppps><ppp><ptpid>0</ptpid><type>pppoe</type><if>pppoe0</if><ports>em0</ports><username>u</username><password>' . base64_encode('p') . '</password></ppp></ppps>'
	. '<nat><outbound><mode>automatic</mode></outbound></nat>'
	. '<pppoes><pppoe><mode>server</mode><interface>opt1</interface><remoteip>10.10.0.7</remoteip><pppoe_subnet>24</pppoe_subnet>'
	. '<localip>10.10.1.1</localip><n_pppoe_units>10</n_pppoe_units><pppoeid>1</pppoeid></pppoe></pppoes>'
	. '<l2tp><mode>server</mode><interface>wan</interface><remoteip>10.20.0.0</remoteip><l2tp_subnet>28</l2tp_subnet><localip>10.20.1.1</localip></l2tp></freesense>';
$stf = '<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet>'
	. '<ipaddrv6>track6</ipaddrv6><track6-interface>wan</track6-interface><track6-prefix-id>5</track6-prefix-id></lan>'
	. '<wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr><ipaddrv6>6rd</ipaddrv6><prefix-6rd>2001:db8::/32</prefix-6rd><gateway-6rd>192.0.2.254</gateway-6rd>'
	. '<prefix-6rd-v4plen>8</prefix-6rd-v4plen></wan></interfaces></freesense>';
$proxyArp = '<freesense format="2.0"><interfaces><wan><enable/><if>em0</if><ipaddr>203.0.113.2</ipaddr><subnet>24</subnet></wan>'
	. '<lan><enable/><if>em1</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan></interfaces>'
	. '<virtualip><vip><mode>proxyarp</mode><interface>wan</interface><uniqid>' . str_repeat('b', 32) . '</uniqid><type>network</type>'
	. '<subnet_bits>28</subnet_bits><subnet>203.0.113.32</subnet></vip></virtualip><nat><outbound><mode>automatic</mode></outbound></nat></freesense>';

// 1.2 default rule set extras (HostDefaults): anti-spoofing per interface and the static route bypass.
$bypass = '<freesense format="2.0"><system/><filter><bypassstaticroutes/></filter><interfaces>'
	. '<lan><enable/><if>em0</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan><wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr><blockbogons/></wan></interfaces>'
	. '<static_routing><gateway><id>' . str_repeat('a', 32) . '</id><enabled>1</enabled><name>LANGW</name><role>lan</role><address>192.168.1.254</address></gateway>'
	. '<route><id>' . str_repeat('b', 32) . '</id><enabled>1</enabled><destination>10.20.0.0/16</destination><gateway>' . str_repeat('a', 32)
		. '</gateway></route></static_routing></freesense>';
$cases = [
	'anti-spoofing, bogons and static route bypass' => [$bypass, ['fs:antispoof', 'fs:staticroutes', 'keep state (sloppy)', '<bogonsv6>', 'set limit table-entries 400000']],
	'OpenVPN' => [$withRules($openvpn, $rule('a', 'openvpn')), ['openvpn']],
	'IPsec' => [$withRules($ipsec, $rule('a', 'enc0')), ['on enc0', 'inbound isakmp']],
	'PPPoE and L2TP servers on a PPPoE WAN' => [$withRules($ppp, $rule('a', 'pppoe') . $rule('b', 'l2tp') . $rule('c', 'wan')), [' on pppoe ', ' on l2tp ', 'nat on pppoe0']],
	'6rd WAN' => [$withRules($stf, $rule('d', 'wan', 'inet6')), ['wan_stf']],
	'Proxy ARP virtual IP' => [$proxyArp, []],
	'OpenVPN and IPsec together' => [$withRules(str_replace('</freesense>', $section[0] . '</freesense>', $openvpn), $rule('a', 'openvpn') . $rule('b', 'enc0')),
		['openvpn', 'on enc0']],
];
$syntax = new FsFilterSyntax();
// The canonical form every activation compares against the running filter (pfctl -n -R -N -v; tables, NAT order, rule count).
$runtime = new FsFilterRuntime($syntax);
$canonical = new ReflectionMethod($runtime, 'canonical');
foreach ($cases as $label => [$xml, $wanted]) {
	$candidate = SavedCandidate::fromDocument(ConfigurationDocument::parse($xml));
	$text = $candidate->text;
	foreach ($wanted as $needle) {
		if (!str_contains($text, $needle)) {
			throw new RuntimeException("The compiled policy for $label lacks '$needle'.");
		}
	}
	$diagnostic = $syntax->diagnostic($text);
	if ($diagnostic !== null) {
		throw new RuntimeException("The native PF parser rejected the policy for $label: $diagnostic");
	}
	try {
		$syntax->staged($text, static fn(string $path): array => $canonical->invoke($runtime, $candidate, $path));
	} catch (RuntimeException $error) {
		throw new RuntimeException("The engine's canonical readback of $label does not match: " . $error->getMessage(), previous: $error);
	}
}
// sshguard: the block rules come from the journal input (ProgramAvailability decides on the appliance whether sshguard is installed).
$revision = str_repeat('a', 64);
$guarded = SavedCandidate::fromInput($revision, $revision, ['lan' => null, 'rules' => [], 'nat' => null, 'login_protection' => ['ssh' => 22, 'gui' => [443]]]);
$text = $guarded->text;
if (!str_contains($text, '<sshguard>') || ($diagnostic = $syntax->diagnostic($text)) !== null) {
	throw new RuntimeException('The native PF parser rejected the sshguard login protection policy: ' . ($diagnostic ?? 'no sshguard rules'));
}
$syntax->staged($text, static fn(string $path): array => $canonical->invoke($runtime, $guarded, $path));
echo 'Native PF parser accepted the capability policies: ' . implode(', ', array_keys($cases)) . ", sshguard login protection.\n";
