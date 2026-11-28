<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\MulticastLinks;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\StoredPolicy;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/fixtures/HostDefaultLines.php';

function ensureBinding(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

function refuseBinding(callable $action): void {
	try {
		$action();
	} catch (InvalidArgumentException | DomainException) {
		return;
	}
	throw new RuntimeException('An unexpected link or policy binding was accepted.');
}

$xml = '<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<wan><enable/><if>em1</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></wan>'
	. '<opt1><enable/><if>em2</if><ipaddr>203.0.113.1</ipaddr><subnet>26</subnet></opt1>'
	. '<opt2><enable/><if>em3</if></opt2></interfaces></freesense>';
$rule = ['action'=>'pass', 'traffic'=>'local-in', 'interface'=>'opt1', 'source'=>'link', 'destination'=>'224.0.0.251',
	'protocol'=>'udp', 'destination_port'=>5353];
$out = array_replace($rule, ['traffic'=>'local-out', 'interface'=>'opt2', 'family'=>'inet6', 'source'=>'interface', 'destination'=>'ff02::fb']);
$doc = ConfigurationDocument::parse($xml);
$map = ['opt1'=>['device'=>'em2','network'=>'203.0.113.0/26'], 'opt2'=>['device'=>'em3']];
ensureBinding(MulticastLinks::choices($doc) === ['roles'=>['lan','opt1','opt2'],'ipv4IngressRoles'=>['lan','opt1']],
	'An interface without a static IPv4 source subnet can still handle local egress and IPv6.');
$links = MulticastLinks::fromDocument($doc, [$rule,$out]);
ensureBinding($links->input === $map, 'Store only the referenced roles and the subnets used by IPv4 ingress.');
$links->requireAssignments($doc);
$devices = ['em2'=>['flags'=>['UP','MULTICAST'], 'inet'=>[['address'=>'203.0.113.4','prefix'=>26]]],
	'em3'=>['flags'=>['UP','MULTICAST']]];
$links->requireDevices($devices);
refuseBinding(fn () => $links->requireDevices(array_replace_recursive($devices, ['em2'=>['inet'=>[['prefix'=>25]]]])));
refuseBinding(fn () => $links->requireDevices(array_replace($devices, ['em3'=>['flags'=>['UP']]])));
$digest = str_repeat('a', 64);
$candidateInput = ['lan'=>'em0','rules'=>[$rule,$out],'nat'=>null,'multicast'=>$map];
$restore = fn (array $input): SavedCandidate => SavedCandidate::fromInput($digest, $digest, $input);
$candidate = $restore($candidateInput);
ensureBinding($candidate->multicast->input === $map && $restore($candidate->input())->text === $candidate->text,
	'Confirmed generations must replay with no XML or native interface lookup.');
foreach ([[], null, ['opt1'=>$map['opt1']], $map + ['lan'=>['device'=>'em0']],
	array_replace($map, ['opt1'=>['device'=>'em0','network'=>'203.0.113.0/26']]),
	array_replace($map, ['opt1'=>['device'=>'em2','network'=>'203.0.113.1/26']]),
	array_replace($map, ['opt1'=>['device'=>'em2','network'=>'0.0.0.0/0']]),
	array_replace($map, ['opt2'=>['device'=>'em2']]), array_replace($map, ['opt2'=>['device'=>'em3','network'=>'203.0.113.0/26']])] as $bad) {
	refuseBinding(fn () => $restore(array_replace($candidateInput, ['multicast'=>$bad])));
}
refuseBinding(fn () => $restore(array_replace($candidateInput, ['dhcp'=>'em3'])));
refuseBinding(fn () => $links->requireAssignments(ConfigurationDocument::parse(str_replace('<if>em2</if>', '<if>em4</if>', $xml))));
$legacy = ['lan'=>'em0','rules'=>[],'nat'=>null];
ensureBinding($restore($legacy)->text === "block drop all\npass quick on lo0 all\n" && $restore($legacy)->input() === $legacy,
	'A pre-multicast generation must remain byte-identical.');

$dir = rtrim(sys_get_temp_dir(), '/') . '/fs-multicast-config-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save($xml);
	$policy = new StoredPolicy($store);
	$initial = $policy->read()['revision'];
	$rebound = str_replace('<if>em2</if>', '<if>em4</if>', $xml);
	$store->save($rebound);
	refuseBinding(fn () => $policy->replace($initial, [['enabled'=>true] + $rule]));
	$current = $policy->replace($policy->read()['revision'], [['enabled'=>true] + $rule]);
	$doc = $store->document();
	(new DOMXPath($doc))->query('/freesense/interfaces/opt1')->item(0)->remove();
	$store->save($doc->saveXML());
	refuseBinding(fn () => SavedCandidate::fromDocument($store->document()));
	$current['rules'][0]['enabled'] = false;
	$policy->replace($policy->read()['revision'], $current['rules']);
	ensureBinding(array_diff_key(SavedCandidate::fromDocument($store->document())->input(), ['host_defaults' => true]) === array_diff_key($legacy, ['host_defaults' => true]),
		'Operators must be able to disable a rule after losing its assignment.');
} finally {
	$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($files as $file) {
		$file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	}
	rmdir($dir);
}
echo "Verified immutable multicast policy links, live interface ownership, rebind conflicts and recovery edits.\n";
