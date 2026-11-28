<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\IngressLinks;
use FreeSense\Firewall\Automatic\OpenVpnPolicy;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Automatic\VpnNetworks;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

/* OpenVPN in the shared engine: automatic outbound NAT for tunnel networks and the OpenVPN rules tab (pf group `openvpn`). */
function expectFw(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

$xml = file_get_contents(__DIR__ . '/fixtures/openvpn/openvpn-1.2.xml');
$doc = ConfigurationDocument::parse(str_replace('<openvpn>', '<nat><outbound><mode>automatic</mode></outbound></nat><openvpn>', $xml));
$policy = OpenVpnPolicy::fromDocument($doc);
expectFw($policy !== null && $policy->input === ['device' => 'em0', 'networks' => ['10.8.0.0/24', '10.10.0.0/30', '10.9.0.0/30'],
	'negate' => ['192.168.50.0/24', '10.9.0.0/30', '10.8.0.0/24', '10.10.0.0/30']],
	'Enabled server, client and override tunnel networks are translated on WAN: ' . json_encode($policy?->input));
expectFw($policy->translation() === "nat on em0 inet from 10.8.0.0/24 to any -> (em0) port 1024:65535\n"
	. "nat on em0 inet from 10.10.0.0/30 to any -> (em0) port 1024:65535\nnat on em0 inet from 10.9.0.0/30 to any -> (em0) port 1024:65535\n", 'NAT text.');
expectFw(OpenVpnPolicy::fromInput($policy->input)->input === $policy->input, 'Journal round trip.');
foreach ([['device' => 'em0', 'networks' => []], ['device' => 'em0;', 'networks' => ['10.0.0.0/8']], ['device' => 'em0', 'networks' => ['10.0.0.1/8']],
	['networks' => ['10.0.0.0/8']], ['anchor' => false], [], ['device' => 'em0', 'networks' => ['2001:db8::/64']]] as $bad) {
	try {
		OpenVpnPolicy::fromInput($bad);
		throw new LogicException('Accepted invalid journal ' . json_encode($bad));
	} catch (InvalidArgumentException) {
	}
}
$manual = ConfigurationDocument::parse(str_replace('<openvpn>', '<nat><outbound><mode>manual</mode></outbound></nat><openvpn>', $xml));
expectFw(!isset(OpenVpnPolicy::fromDocument($manual)?->input['networks']), 'Manual outbound NAT adds no translation.');
$vpns = OpenVpnPolicy::fromInput(['negate' => ['10.8.0.0/24', '2001:db8:8::/64']]);
expectFw($vpns->negate('inet') === ['10.8.0.0/24'] && $vpns->negate('inet6') === ['2001:db8:8::/64'] && $vpns->translation() === ''
	&& $vpns->filter() === '', 'VPN networks by family.');
$disabled = ConfigurationDocument::parse(str_replace('<interfaces>', '<system><disablenegate/></system><interfaces>', $xml));
expectFw(VpnNetworks::fromDocument($disabled) === [], 'Disable Negate rules turns the exemption off.');
$none = ConfigurationDocument::parse('<freesense format="2.0"><interfaces><wan><enable/><if>em0</if></wan></interfaces></freesense>');
expectFw(OpenVpnPolicy::fromDocument($none) === null, 'No OpenVPN, no NAT.');

$choices = IngressLinks::choices($doc);
expectFw(in_array('openvpn', $choices['ingressRoles'], true) && in_array('openvpn', $choices['ingressPassRoles']['inet'], true), 'The OpenVPN tab is offered.');
expectFw(!in_array('openvpn', IngressLinks::choices($none)['ingressRoles'], true), 'No OpenVPN tab without OpenVPN.');
echo "OpenVpnFirewallTest passed\n";
