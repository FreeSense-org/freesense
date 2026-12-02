<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Fleet\NodeHealth;
use FreeSense\Network\VirtualIp\CarpStatus;
use FreeSense\System\CommandOutput;
require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';

$doc = new DOMDocument();
$doc->loadXML('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if></lan></interfaces></freesense>');
$observe = static function (string $output, string $sysctl = '1', int $exit = 0) use ($doc): array {
	$status = new CarpStatus(static fn(array $argv): CommandOutput => $argv[0] === '/sbin/sysctl'
		? new CommandOutput(0, $sysctl) : new CommandOutput($exit, $output));
	return $status->observedBindings($doc);
};
if ($observe('') !== []) throw new RuntimeException('An empty CARP configuration must be observable.');
$xml = $doc->createDocumentFragment();
$xml->appendXML('<virtualip><vip><mode>carp</mode><interface>lan</interface><subnet>192.0.2.10</subnet><subnet_bits>24</subnet_bits><vhid>7</vhid><advskew>0</advskew><advbase>1</advbase><password>fixture</password></vip></virtualip>');
$doc->documentElement->appendChild($xml);
$device = "em0: flags=8843\n";
$address = "\tinet 192.0.2.10 netmask 0xffffff00 broadcast 192.0.2.255 vhid 7\n";
$key = '7@192.0.2.10';
foreach (['MASTER','BACKUP','INIT'] as $role) {
	$output = $device.$address."\tcarp: $role vhid 7 advbase 1 advskew 0\n";
	if ($observe($output) !== [$key => $role]) throw new RuntimeException('Live CARP role was lost.');
}
foreach ([[$device.$address,'1',0,'missing'], [$device.str_replace('vhid 7','vhid 8',$address)."\tcarp: MASTER vhid 7\n",'1',0,'missing'],
	[$device,'0',0,'disabled'], [$device,'',0,'unavailable'], [$device,'1',1,'unavailable'], ['','1',0,'unavailable']] as [$output,$allow,$exit,$expected]) {
	if ($observe($output,$allow,$exit) !== [$key => $expected]) throw new RuntimeException('Ambiguous native CARP state.');
}
if (NodeHealth::carpBindings((object)[$key=>'MASTER']) !== [$key=>'MASTER'] || NodeHealth::carpBindings([]) !== []
	|| NodeHealth::carpBindings(['7@bad'=>'INIT']) !== null || NodeHealth::carpBindings([$key=>'private']) !== null) {
	throw new RuntimeException('Malformed heartbeat CARP observation accepted.');
}
$id = FreeSense\Network\VirtualIp\VirtualIps::entries($doc)[0]['id'];
$alias = $doc->createDocumentFragment();
$alias->appendXML('<vip><mode>ipalias</mode><interface>_vip'.$id.'</interface><subnet>192.0.2.11</subnet><subnet_bits>24</subnet_bits></vip>');
$doc->getElementsByTagName('virtualip')->item(0)->appendChild($alias);
if ($observe($device.$address."\tcarp: BACKUP vhid 7\n") !== [$key=>'BACKUP','7@192.0.2.11'=>'missing']) {
	throw new RuntimeException('An unavailable alias on a live CARP parent was concealed.');
}
echo "Fleet CARP evidence distinguishes live roles, disabled, missing, unavailable and unconfigured.\n";
