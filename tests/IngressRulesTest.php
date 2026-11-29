<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\IngressLinks;
use FreeSense\Firewall\Activation\PolicyPreview;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\StoredPolicy;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function expectIngress(bool $valid, string $message): void {
	if (!$valid) {
		throw new RuntimeException($message);
	}
}
function refuseIngress(callable $operation): void {
	try {
		$operation();
	} catch (InvalidArgumentException | DomainException) {
		return;
	}
	throw new RuntimeException('Expected ingress binding refusal.');
}

// Only an assigned OPT tunnel may use the native package's inert-device proof.
$guard = 0;
$proof = function () use (&$guard): void { ++$guard; };
$down = ['tun_wg0'=>['flags'=>['POINTOPOINT']]];
foreach (['opt1','wan'] as $role) {
	$rule = [['interface'=>$role,'action'=>'block']];
	$tunnel = IngressLinks::fromInput([$role=>['device'=>'tun_wg0']], $rule);
	refuseIngress(fn() => $tunnel->requireDevices($down));
	if ($role === 'opt1') {
		$tunnel->requireDevices($down, $proof);
		refuseIngress(fn() => $tunnel->requireDevices([], $proof));
		refuseIngress(fn() => $tunnel->requireDevices(['tun_wg0'=>['flags'=>['LOOPBACK']]], $proof));
		refuseIngress(fn() => $tunnel->requireDevices($down, static fn() => throw new DomainException('Unverified owner.')));
	} else {
		refuseIngress(fn() => $tunnel->requireDevices($down, $proof));
	}
}
expectIngress($guard === 1, 'Prepared ingress proof ran for an unrelated role or missing device.');
$xml = '<freesense format="2.0"><interfaces>'
	. '<lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<wan><enable/><if>em1</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet><upstream4>198.51.100.254</upstream4>'
	. '<ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6><upstream6>fe80::a</upstream6></wan>'
	. '<opt1><enable/><if>em2</if><ipaddr>203.0.113.1</ipaddr><subnet>24</subnet></opt1>'
	. '<opt2><enable/><if>em3</if><ipaddr>dhcp</ipaddr></opt2></interfaces></freesense>';
$doc = ConfigurationDocument::parse($xml);
$choices = IngressLinks::choices($doc);
expectIngress($choices['ingressRoles'] === ['lan','wan','opt1','opt2']
	// A DHCP optional interface is directly connected, as 1.2 passed on it.
	&& $choices['ingressPassRoles']['inet'] === ['lan','wan','opt1','opt2']
	&& $choices['ingressPassRoles']['inet6'] === $choices['ingressRoles'], 'Wrong family-specific ingress choices.');
$base = ['enabled' => true, 'action' => 'pass', 'source' => 'any', 'destination' => 'any'];
$lan = ['action' => 'pass', 'source' => 'any', 'destination' => 'any'];
$old = ['lan' => 'em0', 'rules' => [$lan], 'nat' => null];
$restore = static fn(array $input): SavedCandidate => SavedCandidate::fromInput(str_repeat('a', 64), str_repeat('b', 64), $input);
$historical = $restore($old);
expectIngress($historical->input() === $old
	&& $historical
	->text === "block drop all\npass quick on lo0 all\npass in quick on em0 inet from any to any tag FS_LAN_PASS keep state (floating)\npass out quick inet all tagged FS_LAN_PASS keep state (floating)\n",
	'Historical LAN generation changed.');
$dhcpLan = ConfigurationDocument::parse(str_replace('<ipaddr>192.0.2.1</ipaddr><subnet>24</subnet>', '<ipaddr>dhcp</ipaddr>', $xml));
expectIngress(in_array('lan', IngressLinks::choices($dhcpLan)['ingressPassRoles']['inet'], true)
	&& IngressLinks::fromContext(IngressLinks::editContext($dhcpLan), [$lan]) === null, 'First-boot DHCP-addressed LAN rules changed.');
$wan = ['interface' => 'wan'] + $base;
$opt = ['interface' => 'opt1'] + $base;
$directory = sys_get_temp_dir() . '/freesense-ingress-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	// DHCP OPT and static WAN ownership are independently tested; this fixture now uses static OPT for WAN activation.
	$xml = str_replace('<opt2><enable/><if>em3</if><ipaddr>dhcp</ipaddr></opt2>', '', $xml);
	$store->save($xml);
	$policy = new StoredPolicy($store);
	$first = $policy->read()['revision'];
	$store->save(str_replace('198.51.100.254', '198.51.100.253', $xml));
	refuseIngress(fn() => $policy->replace($first, [$wan]));
	$store->save($xml);
	$rows = [$base + ['interface' => 'lan'], array_replace($wan, ['action' => 'block', 'log' => true]), $opt, $wan, $wan + ['family' => 'inet6']];
	$saved = $policy->replace($policy->read()['revision'], $rows);
	expectIngress(!isset($saved['rules'][0]['interface']) && !str_contains($store->read(), 'interface="lan"'), 'Saving explicit LAN changed the old XML.');
	$candidate = SavedCandidate::fromDocument($store->document());
	$input = $candidate->input();
	expectIngress($candidate->text === $restore($input)->text && $restore($input)->input() === $input, 'Confirmed ingress journal did not replay exactly.');
	expectIngress($input['ingress'] === ['opt1' => ['device'=>'em2'], 'wan'=>['device'=>'em1','inet'=>'198.51.100.254','inet6'=>'fe80::a']],
		'Journal captured incorrect family or return gateway.');
	expectIngress(str_contains($candidate->text, 'block drop in log quick on em1 inet from any to any label "fs12_ingress_wan"')
		&& str_contains($candidate->text, 'on em2 inet from any to any tag FS_OPT1_PASS')
		&& str_contains($candidate->text, 'reply-to (em1 198.51.100.254)') && str_contains($candidate->text, 'fe80::a')
		&& str_contains($candidate->text, 'pass out quick inet6 all tagged FS_WAN_PASS'), 'Ordered per-interface ingress or egress rules missing.');
	$candidate->requireAssignments($store->document());
	$candidate->ingress->requireDevices(['em1'=>['flags'=>['UP']], 'em2'=>['flags'=>['UP']]]);
	refuseIngress(fn() => $candidate->ingress->requireDevices(['em1'=>['flags'=>['UP']], 'em2'=>['flags'=>['UP','LOOPBACK']]]));
	refuseIngress(fn() => $candidate->requireAssignments(ConfigurationDocument::parse(str_replace('198.51.100.254','198.51.100.253', $xml))));
	refuseIngress(fn() => $candidate->requireAssignments(ConfigurationDocument::parse(str_replace('<if>em2</if>', '<if>em3</if>', $xml))));
	refuseIngress(fn() => $candidate->requireAssignments(ConfigurationDocument::parse(str_replace('opt1>', 'opt3>', $xml))));
	refuseIngress(fn() => $historical->requireAssignments(ConfigurationDocument::parse(str_replace('<if>em0</if>', '<if>em7</if>', $xml))));
	$changed = $input;
	unset($changed['ingress']['opt1']);
	refuseIngress(fn() => $restore($changed));
	$changed = $input;
	$changed['ingress']['wan']['inet'] = '224.0.0.1';
	refuseIngress(fn() => $restore($changed));
	foreach (['fe80::','fe80::1:2:3:4:5','2001:db8:1234::'] as $badGateway) {
		$changed = $input;
		$changed['ingress']['wan']['inet6'] = $badGateway;
		refuseIngress(fn() => $restore($changed));
	}
	$changed = $input;
	$changed['dhcp'] = 'em1';
	refuseIngress(fn() => $restore($changed));
	$changed = $input;
	$changed['ingress']['opt1']['device'] = 'em0';
	refuseIngress(fn() => $restore($changed));
	$changed = $saved['rules'];
	unset($changed[2]['interface']);
	$blind = $policy->replace($saved['revision'], $changed);
	expectIngress($blind === $saved, 'An old client silently moved an existing OPT rule to LAN.');
	$changed[2]['interface'] = 'lan';
	$moved = $policy->replace($saved['revision'], $changed);
	expectIngress(!isset($moved['rules'][2]['interface']), 'Explicit LAN move failed.');
	$store->save(str_replace('<opt1><enable/>', '<opt1><disabled/>', $store->read()));
	refuseIngress(fn() => $policy->replace($policy->read()['revision'], [$opt]));
	$off = $policy->replace($policy->read()['revision'], [array_replace($opt, ['enabled'=>false])]);
	expectIngress($off['rules'][0]['interface'] === 'opt1' && SavedCandidate::fromDocument($store->document())->ingress === null,
		'Retired disabled ordinary rule was lost or activated.');
	$ctx = IngressLinks::editContext(ConfigurationDocument::parse(str_replace('198.51.100.1</ipaddr>', 'dhcp</ipaddr>', $xml)));
	refuseIngress(fn() => IngressLinks::fromContext($ctx, [$wan]));
	expectIngress(IngressLinks::fromContext($ctx, [['action' => 'block', 'interface' => 'wan']])->input === ['wan'=>['device'=>'em1']],
		'DHCP-uplink block unexpectedly captured a return gateway.');
	$ambiguous = ConfigurationDocument::parse(str_replace('<if>em2</if>', '<if>em1</if>', $xml));
	expectIngress(IngressLinks::choices($ambiguous)['ingressRoles'] === ['lan'], 'Ambiguous ingress assignments remained selectable.');
	$bad = $wan;
	$bad['interface'] = 'opt01';
	refuseIngress(fn() => $policy->replace($off['revision'], [$bad]));
	echo "Ordinary ingress role selection, immutable routing, saved revisions and repair passed.\n";
} finally {
	foreach (array_diff(scandir($directory), ['.', '..']) as $file) {
		unlink($directory . '/' . $file);
	}
	rmdir($directory);
}
