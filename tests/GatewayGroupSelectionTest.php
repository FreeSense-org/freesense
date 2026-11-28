<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Network\Gateways\GatewayGroup;
use FreeSense\Network\Gateways\GatewayGroups;
use FreeSense\Network\Gateways\GatewayMonitor;
use FreeSense\Network\Routing\StaticRouteReceipt;
use FreeSense\Network\Routing\StaticRouting;

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
function check(bool $ok,string $note): void { if (!$ok) throw new RuntimeException($note); }
$doc = ConfigurationDocument::parse('<freesense format="2.0"><interfaces><wan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet>'
	.'<upstream4>192.0.2.254</upstream4><ipaddrv6>2001:db8:2::1</ipaddrv6><subnetv6>64</subnetv6><upstream6>fe80::ff</upstream6></wan><lan><enable/>'
	.'<if>em0</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan></interfaces><routing6><enable/></routing6></freesense>');
$dir = realpath(sys_get_temp_dir()).'/fs-groups-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
try {
	$store = new ConfigurationStore($dir);
	$monitor = new GatewayMonitor($store,$dir);
	$receipt = new StaticRouteReceipt($dir);
	$rev = static fn(): string => StaticRouting::draft($doc)['revision'];
	$first = ['name'=>'PrimaryLink','role'=>'lan','address'=>'198.51.100.2','enabled'=>true];
	$a = StaticRouting::saveGateway($doc,$rev(),null,$first)['id'];
	$b = StaticRouting::saveGateway($doc,$rev(),null,array_replace($first,['name'=>'SecondLink','address'=>'198.51.100.3']))['id'];
	$confirm = static function() use($doc,$receipt): void {
		$defs = StaticRouting::definitions($doc);
		$gateways = array_diff_key(StaticRouting::gatewayBindings($doc,$defs),['wan4'=>true,'wan6'=>true]);
		$receipt->save(['boot'=>'123.0','active'=>['definitions'=>$defs,'routes'=>[],'gateways'=>$gateways],'previous'=>null,'owned'=>[],'pending'=>null]);
	};
	$fields = ['id'=>str_repeat('5',32),'name'=>'Uplinks','members'=>[['gateway'=>'wan4','tier'=>3],['gateway'=>$b,'tier'=>1],['gateway'=>$a,'tier'=>1]]];
	$group = GatewayGroup::fromFields($fields);
	$review = GatewayGroups::review($doc,$group);
	$observations = static fn(): array => $monitor->groupInputs($doc,1000);
	$sample = static function(array $entries,int $time = 1000) use ($dir): void {
		PrivateFile::replace($dir.'/sample.json',json_encode(['at'=>$time,'entries'=>$entries],JSON_THROW_ON_ERROR));
	};
	$entry = static fn(string $id,array $metrics): array => ['key'=>$review[$id]['binding'],'source'=>$review[$id]['link']['primary'],'metrics'=>$metrics];
	$healthy = [1500,200,0];
	$backup = ['wan4'=>$entry('wan4',$healthy)];
	$none = ['state'=>'unavailable','tier'=>null,'members'=>[]];
	check($group->select($review,$observations()) === $none && !isset($observations()[$a]),'An unapproved gateway or absent monitor qualified.');
	$confirm();
	$healthyBoth = [$a=>$entry($a,$healthy),$b=>$entry($b,$healthy)];
	$sample($backup+$healthyBoth);
	check($group->select($review,$observations()) === ['state'=>'available','tier'=>1,'members'=>[$b,$a]],'Equal-tier links followed sample order or included a lower-priority link.');
	$sample($backup+$healthyBoth,992);
	check($group->select($review,$observations())['members'] === [$b,$a],'Rejected a verified sample on its final eligible second.');
	foreach (['cfg-0123456789abcdef',str_repeat('A',64),str_repeat('a',63)] as $bad) {
		$invalid = [$a=>['binding'=>$bad,'monitor_disabled'=>false]];
		check($group->select($invalid,[$a=>['binding'=>$bad,'health'=>'healthy']]) === $none,'Malformed binding identity qualified.');
	}
	foreach ([
		[[200000,1,10], [true,true,true,true]],
		[[200001,1,10], [true,true,true,true]],
		[[500000,1,20], [true,true,true,true]],
		[[1000,1,21], [true,false,true,false]],
		[[500001,1,0], [true,true,false,false]],
		[[500001,1,21], [true,true,false,false]],
		[[0,0,100], [true,false,true,false]],
		[[0,0,0], [false,false,false,false]],
		[[0,0,101], [false,false,false,false]],
	] as [$metrics,$eligibility]) {
		$sample($backup+[$a=>$entry($a,$metrics)]);
		foreach (array_keys(GatewayGroup::TRIGGERS) as $n=>$trigger) {
			$result = GatewayGroup::fromFields($fields+['trigger'=>$trigger])->select($review,$observations());
			check($result['members'] === ($eligibility[$n] ? [$a] : ['wan4']),"Incorrect $trigger transition for ".json_encode($metrics));
		}
	}
	foreach ([
		[[$a=>$entry($a,$healthy)],991],
		[[$a=>$entry($a,$healthy)],1001],
		[[$a=>array_replace($entry($a,$healthy),['source'=>'198.51.100.30'])],1000],
		[[$a=>array_replace($entry($a,$healthy),['key'=>str_repeat('a',64)])],1000],
	] as [$entries,$at]) {
		$sample($entries,$at);
		check($group->select($review,$observations()) === $none,'Stale, future, unbound or wrong-source observations supplied a route.');
	}
	$sample($backup+$healthyBoth);
	StaticRouting::saveGateway($doc,$rev(),$a,$first+['monitor_disabled'=>true]);
	$optout = GatewayGroups::review($doc,$group);
	check($group->select($optout,$observations())['members'] === [$b], 'An unapproved opt-out overrode independent gateway ownership.');
	$confirm();
	$sample([]);
	check($group->select($review,$observations()) === $none,'A new opt-out inherited old group approval.');
	check($group->select($optout,$observations())['members'] === [$a],'Explicit independently approved monitoring opt-out did not qualify.');
	StaticRouting::saveGateway($doc,$rev(),$a,array_replace($first,['enabled'=>false]));
	$confirm();
	check($group->select($optout,$observations()) === $none,'Administratively disabled gateway treated as unmonitored.');
	$single6 = GatewayGroup::fromFields(['id'=>str_repeat('6',32),'name'=>'V6','members'=>[['gateway'=>'wan6','tier'=>5]]]);
	$review6 = GatewayGroups::review($doc,$single6);
	$v6 = ['key'=>$review6['wan6']['binding'],'metrics'=>$healthy];
	foreach (['fe80::1%em1'=>true,'fe80::1%em0'=>false,'2001:db8:2::1'=>false,'fe80::1'=>false] as $source=>$valid) {
		$sample(['wan6'=>$v6+['source'=>$source]]);
		check($single6->select($review6,$observations())['members'] === ($valid ? ['wan6'] : []),'Incorrect IPv6 source binding.');
	}
	$doc->getElementsByTagName('if')->item(0)->textContent = 'em7';
	$sample(['wan6'=>$v6+['source'=>'fe80::1%em1']]);
	check($single6->select($review6,$observations()) === $none,'Reassigned default link reused a previous decision.');
} finally {
	foreach (glob($dir.'/*') as $file) unlink($file);
	rmdir($dir);
}
echo "Trigger matrix, tier ordering, restored members, unapproved opt-out, stale observations and IPv6 source scope passed.\n";
