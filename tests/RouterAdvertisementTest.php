<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Network\RouterAdvertisement\RouterAdvertisement as Advertisement;
use FreeSense\Network\Interfaces\StaticIpv6;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function expectRa(bool $valid, string $message): void {
	if (!$valid) {
		throw new RuntimeException($message);
	}
}
function refuseRa(callable $operation, ?string $field = null): void {
	try {
		$operation();
	} catch (InvalidArgumentException | DomainException $failure) {
		expectRa($field === null || ($failure instanceof InvalidField && $failure->field === $field), 'Wrong form field.');
		return;
	}
	throw new RuntimeException('Expected a refused router advertisement.');
}

$doc = ConfigurationDocument::parse('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if></lan>'
	. '<wan><enable/><if>em1</if></wan></interfaces><firewall><rule id="' . str_repeat('a', 32)
	. '" enabled="true" action="pass" source="any" destination="any" family="inet6"/></firewall></freesense>');
$never = static fn() => throw new RuntimeException('Unexpected native device lookup.');
$initial = Advertisement::snapshot($doc);
expectRa($initial['mode'] === 'disabled' && $initial['priority'] === 'normal' && $initial['dns'] === [] && !$initial['bindingValid'],
	'Fresh settings incorrectly advertise an unassigned network.');
refuseRa(fn() => Advertisement::edit($doc, $initial['revision'], 'unmanaged', 'normal', [], $never), 'mode');
StaticIpv6::save($doc, '2001:db8:10::1/64', '2001:db8:20::1/64', '2001:db8:20::2');
$before = SavedCandidate::fromDocument($doc);
$draft = Advertisement::snapshot($doc);
expectRa($draft['network'] === '2001:db8:10::/64' && $draft['device'] === 'em0' && $draft['bindingValid']
	&& $draft['revision'] !== $initial['revision'] && !isset($before->input()['router_advertisement'])
	&& !str_contains($before->text, 'routeradv'), 'Static assignment or historical bytes changed.');
refuseRa(fn() => Advertisement::edit($doc, $initial['revision'], 'disabled', 'normal', [], $never));
foreach ([['bogus','normal',[],'mode'], ['unmanaged','medium',[],'priority'], ['unmanaged','normal',array_fill(0,5,'fd00::1'),'dns'],
	['unmanaged','low',['2001:db8:0:0::53','2001:db8::53'],'dns'], ['disabled','high',['fe80::1'],'dns'],
	['disabled','high',['2001:db8::/64'],'dns'], ['disabled','low',['ff02::2'],'dns']] as [$mode,$priority,$dns,$field]) {
	refuseRa(fn() => Advertisement::edit($doc, $draft['revision'], $mode, $priority, $dns, $never), $field);
}
$address = ['address' => 'fe80::12', 'prefix' => 64, 'scope' => 'link', 'flags' => []];
$nic = ['flags' => ['UP', 'MULTICAST'], 'inet6' => [$address]];
$observe = static fn(string $device): string => Advertisement::sourceFromDevices(['em0' => $nic], $device);
foreach ([['flags'=>['UP']], ['flags'=>['LOOPBACK','UP','MULTICAST']], ['inet6'=>[]], ['inet6'=>[$address,$address]],
	['inet6'=>[array_replace($address,['flags'=>['tentative']])]], ['inet6'=>[array_replace($address,['flags'=>['duplicated']])]]] as $wrong) {
	$lookup = static fn(string $dev) => Advertisement::sourceFromDevices(['em0' => array_replace($nic, $wrong)], $dev);
	refuseRa(fn() => Advertisement::edit($doc, $draft['revision'], 'unmanaged', 'normal', [], $lookup), 'mode');
}
$saved = Advertisement::edit($doc, $draft['revision'], 'unmanaged', 'high', ['2001:0db8:0:0::53','fd00::53'], $observe);
expectRa($saved['dns'] === ['2001:db8::53','fd00::53'] && $saved['source'] === 'fe80::12', 'Canonical ordered DNS or source missing.');
$settings = Advertisement::fromDocument($doc);
$native = $settings->render();
foreach (['interface em0 {', 'AdvRASrcAddress { fe80::12; };', 'AdvDefaultPreference high;', 'AdvDefaultLifetime 1800;',
	'prefix 2001:db8:10::/64 {', 'AdvManagedFlag off;', 'AdvOtherConfigFlag off;', 'AdvOnLink on;', 'AdvAutonomous on;',
	'AdvValidLifetime 86400;', 'AdvPreferredLifetime 14400;', 'RDNSS 2001:db8::53 fd00::53 { AdvRDNSSLifetime 1800;'] as $line) {
	expectRa(str_contains($native, $line), "Missing daemon setting $line");
}
$candidate = SavedCandidate::fromDocument($doc);
$permit = $candidate->advertisement;
$permit->requireSource(['em0'=>$nic]);
refuseRa(fn() => $permit->requireSource(['em0'=>array_replace($nic,['inet6'=>[array_replace($address,['address'=>'fe80::34'])]])]));
$restore = fn(array $in) => SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $in);
$replay = $restore($candidate->input());
expectRa($replay->input() === $candidate->input() && $replay->text === $candidate->text, 'RA permissions changed at journal recovery.');
$digest = hash('sha256', $native);
$label = rtrim(strtr(base64_encode(hex2bin($digest)), '+/', '-_'), '=');
expectRa($permit->input['configuration'] === $digest && substr_count($candidate->text, "label \"fs12_ra_$label\"") === 6
	&& substr_count($permit->render(), 'icmp6-type routersol no state') === 3 && substr_count($permit->render(), 'icmp6-type routeradv no state') === 3
	&& str_contains($permit->render(), 'from :: to ff02::2 icmp6-type routersol no state')
	&& str_contains($permit->render(), 'from fe80::12 to ff02::1 icmp6-type routeradv no state')
	&& strpos($candidate->text, 'block drop out quick on em0 inet6 proto ipv6-icmp all icmp6-type routeradv')
		< strpos($candidate->text, 'tag FS_LAN_PASS'), 'Grant, service approval, scoped source or priority over ordinary transit is wrong.');
$input = $candidate->input();
foreach ([['device'=>'em1'], ['network'=>'2001:db8:20::/64'], ['configuration'=>str_repeat('x',64)], ['source'=>'fe80::'],
	['source'=>'fe80::1%em0'], ['network'=>'fd00::1/64'], ['source'=>'2001:db8::9'], ['extra'=>'field']] as $invalid) {
	refuseRa(fn() => $restore(array_replace($input,['router_advertisement'=>array_replace($permit->input,$invalid)])));
}
refuseRa(fn() => $restore(array_diff_key($input, ['nd6'=>true])));
$same = Advertisement::edit($doc,$saved['revision'],'unmanaged','high',$saved['dns'],$observe);
expectRa($same === $saved, 'Equal saved settings changed the revision.');
Advertisement::edit($doc,$saved['revision'],'unmanaged','low',[],$observe);
$next = SavedCandidate::fromDocument($doc);
expectRa($next->text !== $candidate->text && $next->advertisement->input['configuration'] !== $digest
	&& !str_contains(Advertisement::fromDocument($doc)->render(), 'RDNSS'), 'DNS removal or priority change reused an old approval.');
$old = ConfigurationDocument::parse($doc->saveXML());
StaticIpv6::clear($doc);
refuseRa(fn() => $candidate->requireAssignments($doc));
refuseRa(fn() => SavedCandidate::fromDocument($doc));
$retired = Advertisement::snapshot($doc);
expectRa(!$retired['bindingValid'], 'Removed IPv6 assignment still appears usable.');
$repaired = Advertisement::edit($doc, $retired['revision'], 'disabled', 'normal', [], $never);
expectRa($repaired['mode'] === 'disabled' && SavedCandidate::fromDocument($doc)->advertisement === null, 'Cannot disable a retired LAN.');
Advertisement::edit($old, Advertisement::snapshot($old)['revision'], 'disabled', 'normal', [], $never);
$restored = SavedCandidate::fromDocument($old);
expectRa($restored->text === $before->text && $restored->input() === $before->input(), 'Disabling RA changed existing policy.');
echo "LAN RA settings, unique live source, reviewed DNS and prefix, ordered scoped PF permissions, repair and recovery passed.\n";
