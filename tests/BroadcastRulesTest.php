<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\BroadcastLinks;
use FreeSense\Firewall\MulticastLinks;
use FreeSense\Firewall\PolicyRule;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\StoredPolicy;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/fixtures/HostDefaultLines.php';

function expectBroadcast(bool $condition, string $message): void {
	if (!$condition) {
		throw new RuntimeException($message);
	}
}

function refuseBroadcast(callable $operation): void {
	try {
		$operation();
	} catch (InvalidArgumentException | DomainException) {
		return;
	}
	throw new RuntimeException('A broadcast with invalid scope or stale bindings was accepted.');
}

$xml = '<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<opt1><enable/><if>em1</if><ipaddr>198.51.100.113</ipaddr><subnet>28</subnet></opt1>'
	. '<opt2><enable/><if>em3</if><ipaddr>dhcp</ipaddr></opt2>'
	. '<wan><enable/><if>em2</if></wan></interfaces></freesense>';
$doc = ConfigurationDocument::parse($xml);
$incoming = ['action'=>'pass', 'traffic'=>'broadcast-in', 'interface'=>'lan', 'source'=>'link', 'destination'=>'link-broadcast',
	'protocol'=>'udp', 'destination_port'=>29021];
$limited = array_replace($incoming, ['destination'=>'255.255.255.255']);
$out = array_replace($incoming, ['action'=>'block', 'log'=>true, 'traffic'=>'broadcast-out', 'interface'=>'opt1', 'source'=>'lan',
	'source_port'=>42100, 'source_port_end'=>42190]);
$multicast = array_replace($incoming, ['traffic'=>'local-in', 'destination'=>'224.0.0.251', 'destination_port'=>5353]);
$transit = ['action'=>'block', 'source'=>'any', 'destination'=>'198.51.100.114'];
$rules = [$transit, $incoming, $limited, $out, $multicast];
$map = ['lan'=>['device'=>'em0','network'=>'192.0.2.0/24'], 'opt1'=>['device'=>'em1','network'=>'198.51.100.112/28']];
$links = BroadcastLinks::fromDocument($doc, $rules);
expectBroadcast($links->input === $map && $links->directed('opt1') === '198.51.100.127', 'Expected the exact role and resolved network.');
$choices = BroadcastLinks::choices(MulticastLinks::editContext($doc));
expectBroadcast(array_keys($choices) === ['lan','opt1'] && $choices['opt1']['last'] - $choices['opt1']['first'] === 15,
	'Only eligible IPv4 broadcast links are offered.');
$digest = str_repeat('8',64);
$restore = fn (array $input): SavedCandidate => SavedCandidate::fromInput($digest, $digest, $input);
$base = ['lan'=>'em0','rules'=>[$multicast],'nat'=>null,'multicast'=>['lan'=>$map['lan']]];
$original = $restore($base);
expectBroadcast(!isset($original->input()['broadcast']) && $original->text === "block drop all\npass quick on lo0 all\n"
	. "pass in quick on em0 inet proto udp from 192.0.2.0/24 to 224.0.0.251 port 5353 no state label \"fs12_local_lan\"\n",
	'Old multicast journal inputs and native policy must remain stable.');
$input = array_replace($base, ['rules'=>$rules,'broadcast'=>$map]);
$restored = $restore($input);
expectBroadcast($restore($restored->input())->text === $restored->text, 'Confirmed broadcast policy must replay exactly.');
expectBroadcast($restored->text === "block drop all\npass quick on lo0 all\nblock drop in quick on em0 inet from any to 198.51.100.114\n"
	. "pass in quick on em0 inet proto udp from 192.0.2.0/24 to 192.0.2.255 port 29021 no state label \"fs12_bcast_lan\"\n"
	. "pass in quick on em0 inet proto udp from 192.0.2.0/24 to 255.255.255.255 port 29021 no state label \"fs12_bcast_lan\"\n"
	. "block drop out log quick on em1 inet proto udp from 192.0.2.0/24 port 42100:42190 to 198.51.100.127 port 29021 no state label \"fs12_bcast_opt1_3c5a0bbd328459974c3d880db59e9d7e\"\n"
	. substr($original->text, strlen("block drop all\npass quick on lo0 all\n")), 'Local, ordinary and multicast rules must preserve order and isolation.');
$peer = ['lan'=>'em0','rules'=>[array_replace($out,['source'=>'opt2'])],'nat'=>null,
	'broadcast'=>['opt1'=>$map['opt1'], 'opt2'=>['device'=>'em3','network'=>'192.0.2.0/24']]];
$normal = $restore($peer);
$moved = $restore(array_replace_recursive($peer,['broadcast'=>['opt2'=>['device'=>'em4']]]));
$renamed = $peer;
$renamed['rules'][0]['source'] = 'opt3';
$renamed['broadcast']['opt3'] = $renamed['broadcast']['opt2'];
unset($renamed['broadcast']['opt2']);
expectBroadcast($restore($normal->input())->text === $normal->text && $moved->text !== $normal->text
	&& $restore($renamed)->text !== $normal->text, 'The operator must review a moved source device or role even when both subnet and egress stay the same.');
foreach ([['source'=>'any'], ['source'=>'opt1'], ['interface'=>'wan'], ['family'=>'inet6'], ['protocol'=>'tcp'], ['destination'=>'198.51.100.127'],
	['destination'=>'224.0.0.251'], ['destination_port'=>0], ['destination_port_end'=>29022], ['interface'=>'em0']] as $bad) {
	refuseBroadcast(fn () => PolicyRule::fromRecord(array_replace($incoming,$bad), 1));
}
foreach ([['destination'=>'255.255.255.255'],['source'=>'link'],['source'=>'wan'],['source'=>'opt1']] as $bad) {
	refuseBroadcast(fn () => PolicyRule::fromRecord(array_replace($out,$bad), 1));
}
foreach (['0.0.0.0/0','127.0.0.0/8','64.0.0.0/2','224.0.0.0/24','192.0.2.0/31','192.0.2.1/32','192.0.2.0/25','192.0.2.1/28'] as $bad) {
	refuseBroadcast(fn () => $restore(array_replace_recursive($input, ['broadcast'=>['opt1'=>['network'=>$bad]]])));
}
refuseBroadcast(fn () => $restore(array_replace_recursive($input, ['multicast'=>['lan'=>['network'=>'192.0.2.0/25']]])));
refuseBroadcast(fn () => $restore(array_replace($input, ['broadcast'=>[]])));
refuseBroadcast(fn () => $restore(array_replace($input, ['broadcast'=>$map+['opt9'=>['device'=>'em4','network'=>'10.0.0.0/24']]])));
refuseBroadcast(fn () => $links->requirePolicyLinks('em0','em1'));
$devices = ['em0'=>['flags'=>['UP','BROADCAST'], 'inet'=>[['address'=>'192.0.2.1','prefix'=>24]]],
	'em1'=>['flags'=>['UP','BROADCAST'], 'inet'=>[['address'=>'198.51.100.113','prefix'=>28]]]];
$links->requireDevices($devices);
refuseBroadcast(fn () => $links->requireDevices(array_replace_recursive($devices,['em1'=>['inet'=>[['prefix'=>29]]]])));
foreach ([['UP'],['BROADCAST'],['UP','BROADCAST','LOOPBACK'],['UP','BROADCAST','POINTOPOINT']] as $bad) {
	refuseBroadcast(fn () => $links->requireDevices(array_replace($devices,['em0'=>['flags'=>$bad,'inet'=>$devices['em0']['inet']]])));
}
$dir = sys_get_temp_dir() . '/fs-broadcast-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save($xml);
	$policy = new StoredPolicy($store);
	$list = $policy->replace($policy->read()['revision'], array_map(static fn (array $row): array => ['enabled'=>true] + $row, $rules));
	$candidate = SavedCandidate::fromDocument($store->document());
	expectBroadcast(withoutHostDefaults($candidate->text) === $restored->text, 'Saved XML rules must agree with independently restored input.');
	$candidate->requireAssignments($store->document());
	$changed = str_replace('<if>em1</if>', '<if>em4</if>', $store->document()->saveXML());
	$store->save($changed);
	refuseBroadcast(fn () => $candidate->requireAssignments($store->document()));
	refuseBroadcast(fn () => $policy->replace($list['revision'], $list['rules']));
	$store->save(str_replace('<if>em4</if>', '<if>em4</if><gateway>upstream</gateway>', $changed));
	refuseBroadcast(fn () => SavedCandidate::fromDocument($store->document()));
	$list['rules'][3]['enabled'] = false;
	$policy->replace($policy->read()['revision'], $list['rules']);
	expectBroadcast(array_keys(SavedCandidate::fromDocument($store->document())->broadcast->input) === ['lan'],
		'Disabling a withdrawn pair permits recovery without retaining egress.');
} finally {
	$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($files as $file) {
		$file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	}
	rmdir($dir);
}
echo "Verified scoped UDP broadcast rule order, stable journal replay, selected networks, disabled recovery and live interface checks.\n";
