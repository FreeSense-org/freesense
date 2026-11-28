<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Network\Gateways\GatewayGroupActivation;
use FreeSense\Network\Gateways\GatewayGroupGeneration;
use FreeSense\Network\Gateways\GatewayGroupJournal;
use FreeSense\Network\Gateways\GatewayGroups;
use FreeSense\Network\Gateways\GatewayMonitor;
use FreeSense\Network\Gateways\GatewaySource;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Routing\StaticRouteReceipt;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\Network\VirtualIp\VirtualIpReceipt;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\System\CommandOutput;

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
require __DIR__.'/FakeNetworkFacts.php';
function check(bool $ok,string $msg): void { if (!$ok) throw new LogicException($msg); }
function rejected(callable $call): void {
	try { $call(); } catch (DomainException|InvalidArgumentException|RuntimeException|JsonException) { return; }
	throw new LogicException('Expected the gateway group operation to refuse.');
}
$doc = ConfigurationDocument::parse('<freesense format="2.0"><interfaces>'
	.'<lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan>'
	.'<wan><enable/><if>em1</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet><upstream4>198.51.100.254</upstream4>'
	.'<ipaddrv6>2001:db8:2::1</ipaddrv6><subnetv6>64</subnetv6><upstream6>fe80::ff</upstream6></wan></interfaces><routing6><enable/></routing6></freesense>');
$gw = ['name'=>'Peer','enabled'=>true,'role'=>'lan','address'=>'192.0.2.2','monitor_disabled'=>true];
$a = StaticRouting::saveGateway($doc,StaticRouting::draft($doc)['revision'],null,$gw)['id'];
$vip = ['id'=>str_repeat('9',32),'role'=>'lan','address'=>'192.0.2.45'];
VirtualIps::replace($doc,VirtualIps::draft($doc)['revision'],[$vip]);
$draft = static fn(): string => GatewayGroups::draft($doc)['revision'];
$primary = ['name'=>'Primary','members'=>[['gateway'=>$a,'tier'=>1,'vip'=>$vip['id']],['gateway'=>'wan4','tier'=>2]]];
$gid = GatewayGroups::save($doc,$draft(),null,$primary)['id'];
$v6 = GatewayGroups::save($doc,$draft(),null,['name'=>'IPvSix','members'=>[['gateway'=>'wan6','tier'=>1]]])['id'];
$text = "em0: flags=8943<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500\n\tether 02:00:00:00:00:01\n\tinet 192.0.2.1/24\n\tinet 192.0.2.45/32\n"
	."em1: flags=8943<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500\n\tinet 198.51.100.1/24\n\tinet6 2001:db8:2::1/64\n\tinet6 fe80::1%em1/64\n";
$interfaces = IfconfigFixture::collector(static function() use (&$text): string {
	return $text;
});
$defaults = ['inet'=>'198.51.100.254','inet6'=>'fe80::ff%em1'];
$net = new FakeNetworkFacts();
$net->routeResolver = static function (string $family, ?int $fib) use (&$defaults): array {
	check($fib === 0 && isset($defaults[$family]), 'Unexpected FIB operation.');
	$direct = static fn(string $destination, int $prefix, string $device): array => ['destination' => $destination, 'prefix' => $prefix, 'gateway' => 'link#1',
		'flags' => ['U'], 'interface' => $device, 'mtu' => 0, 'weight' => 1, 'expire' => 0];
	$default = ['destination' => $family === 'inet' ? '0.0.0.0' : '::', 'prefix' => 0, 'gateway' => explode('%', $defaults[$family])[0], 'flags' => ['U', 'G'],
		'interface' => 'em1', 'mtu' => 0, 'weight' => 1, 'expire' => 0];
	return $family === 'inet' ? [$default, $direct('192.0.2.0', 24, 'em0'), $direct('198.51.100.0', 24, 'em1')] : [$default, $direct('fe80::', 64, 'em1')];
};
$source = new GatewaySource(static fn(array $args): CommandOutput => throw new LogicException('Unexpected native operation.'), $net);
$dir = realpath(sys_get_temp_dir()).'/fs-group-apply-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
try {
	$store = new ConfigurationStore($dir);
	$boot = '123.0';
	$service = new GatewayGroupActivation($store,$dir,$interfaces,$source,static function() use (&$boot):string { return $boot; });
	$receipt = new StaticRouteReceipt($dir);
	$vipReceipt = new VirtualIpReceipt($dir);
	$journal = new GatewayGroupJournal($dir);
	$status = static fn(): array => $service->status($doc);
	$decision = static fn(): array => $service->decisions($doc,1000)['groups'];
	$initial = $status();
	$apply = static fn(): array => $service->apply($doc,$draft(),$status()['revision']);
	check($initial['pending'] && !$initial['can_rollback'] && !$decision(),'Unapproved draft became a decision.');
	rejected($apply);
	$defs = StaticRouting::definitions($doc);
	$active = ['definitions'=>$defs,'routes'=>[],'gateways'=>array_intersect_key(StaticRouting::gatewayBindings($doc,$defs),[$a=>true])];
	$receipt->save(['boot'=>$boot,'active'=>$active,'previous'=>null,'owned'=>[],'pending'=>null]);
	rejected($apply);
	$vipMap = VirtualIps::approvedLinks($doc,[$vip]);
	$vipRecord = ['boot'=>$boot,'active'=>$vipMap,'previous'=>null,'owned'=>[$vip['id']=>$vipMap[$vip['id']]+['hardware'=>'02:00:00:00:00:01']]];
	$vipReceipt->save($vipRecord);
	$authorities = [hash_file('sha256',$dir.'/static-route-ownership.json'),hash_file('sha256',$dir.'/virtual-ip-ownership.json'),$doc->saveXML()];
	$published = $apply();
	$withWeight = $gw + ['weight'=>3];
	StaticRouting::saveGateway($doc,StaticRouting::draft($doc)['revision'],$a,$withWeight);
	rejected($apply);
	check($journal->read()['approved']->weights === [],'An unapproved static gateway weight entered the group journal.');
	StaticRouting::saveGateway($doc,StaticRouting::draft($doc)['revision'],$a,$gw + ['weight'=>1]);

	check(!$published['pending'] && $published['can_rollback'] && $published['approved'] === $published['saved'] && $published === $apply(),'Unstable idempotent approval.');
	check((fileperms($dir.'/gateway-group-approval.json') & 0777) === 0600,'Approval file permissions differ.');
	rejected(fn()=>$service->apply($doc,$draft(),$initial['revision']));
	$generation = $journal->read()['approved'];
	$wire = $generation->input();
	check(GatewayGroupGeneration::fromInput($wire)->digest === $generation->digest,'Closed receipt did not round trip.');
	foreach (['extra','missing','family','vip','role','order','off','member','orphan'] as $case) {
		$bad = $wire;
		match ($case) {
			'extra'=>$bad['spare']=true, 'missing'=>$bad['gateways']=[], 'family'=>$bad['groups'][0]['members'][0]['gateway']='wan6',
			'vip'=>$bad['virtual_ips'][$vip['id']]['device']='em1', 'role'=>$bad['gateways']['wan6']['link']['role']='lan',
			'order'=>$bad['gateways']=array_reverse($bad['gateways'],true), 'off'=>$bad['gateways']['wan4']['monitor_disabled']=true,
			'member'=>$bad['groups'][0]['members'][0]['tier']='1', 'orphan'=>$bad['groups']=[],
		};
		rejected(fn()=>GatewayGroupGeneration::fromInput($bad));
	}
	$sample = static function(string $src6) use ($dir,$generation): void {
		$entries = [];
		foreach (['wan4'=>'198.51.100.1','wan6'=>$src6] as $id=>$source) {
			$entries[$id] = ['key'=>GatewayMonitor::identity($generation->gateways[$id]['link']),'source'=>$source,'metrics'=>[1500,200,0]];
		}
		PrivateFile::replace($dir.'/sample.json',json_encode(['entries'=>$entries,'at'=>1000],JSON_THROW_ON_ERROR));
	};
	$sample('fe80::1%em1');
	$result = $decision();
	check($result[$gid]['members'] === [$a] && $result[$gid]['paths'][$a]['local_address'] === '192.0.2.45'
		&& $result[$gid]['paths'][$a]['gateway'] === '192.0.2.2' && $result[$gid]['paths'][$a]['source'] === '192.0.2.1','Local VIP changed the forwarding next hop or source.');
	check($result[$v6]['paths']['wan6'] === ['device'=>'em1','gateway'=>'fe80::ff%em1','source'=>'fe80::1%em1','local_address'=>'2001:db8:2::1'],
		'IPv6 zone or approved interface source lost.');
	$sample('fe80::9%em1');
	check($decision()[$v6]['members'] === [],'Old source on the same IPv6 scope qualified.');
	$sample('fe80::1%em1');
	$reported = static fn(int $now = 1000): array => $service->operationalStatus($doc,$now);
	$sample('fe80::1%em1');
	$summary = $reported();
	check(!$summary['pending'] && !isset($summary['approved'],$summary['saved'],$summary['revision']) && count($summary['groups']) === 2,
		'Status exposed an approval token or omitted groups.');
	$member = (array)$summary['gateways'];
	check($member[$a]['name'] === 'Peer' && $member[$a]['state'] === 'unmonitored' && $member['wan6']['state'] === 'online'
		&& $member['wan6']['address'] === 'fe80::ff%em1' && $member['wan6']['source'] === 'fe80::1%em1','Status lost a confirmed name, zone, or monitor opt-out.');
	check($summary['groups'][0]['members'][0]['selected'] && $summary['groups'][0]['tier'] === 1 && $summary['counts']['online'] === 3,
		'Tier/status count differs from approved selection.');
	$late = $reported(1009);
	check($late['groups'][1]['tier'] === null && $late['gateways']->wan6['state'] === 'stale' && $late['gateways']->wan6['sampled_at'] === 1000,
		'Stale data qualified or was reported as absent.');
	unlink($dir.'/sample.json');
	$absent = $reported();
	check($absent['gateways']->wan6['state'] === 'absent' && $absent['gateways']->wan6['sampled_at'] === null,'Absent data reported as a measurement.');
	foreach ([[[0,0,0],'pending'],[[210000,100,0],'degraded'],[[0,0,100],'down']] as [$values,$expect]) {
		PrivateFile::replace($dir.'/sample.json',json_encode(['at'=>1000,'entries'=>['wan6'=>[
			'key'=>GatewayMonitor::identity($generation->gateways['wan6']['link']),'source'=>'fe80::1%em1','metrics'=>$values]]]));
		$row = $reported();
		check($row['gateways']->wan6['state'] === $expect && $row['gateways']->wan6['sampled_at'] === 1000,'Measured warning/down/pending status was lost.');
		if ($expect === 'down') check($row['groups'][1]['tier'] === 1 && $row['groups'][1]['members'][0]['selected']
			&& $row['groups'][1]['state'] === 'degraded','High loss permitted by trigger must remain visible as a selected degraded group.');
	}
	$sample('fe80::1%em1');
	$privateDraft = GatewayGroups::save($doc,$draft(),null,['name'=>'HiddenGroup','description'=>'Unapproved wording','members'=>[['gateway'=>'wan4','tier'=>1]]]);
	$temp = $reported();
	check($temp['pending'] && !str_contains(json_encode($temp),'HiddenGroup') && !str_contains(json_encode($temp),'Unapproved wording')
		&& !str_contains(json_encode($temp),$privateDraft['id']),'The status grant saw draft contents.');
	GatewayGroups::remove($doc,$draft(),$privateDraft['id']);
	$invalidDraft = $doc->documentElement->appendChild($doc->createElement('gateway_groups'));
	$temp = $reported();
	check($temp['pending'] && $temp['groups'] === $summary['groups'],'Malformed, unapproved group data obscured the active generation.');
	$doc->documentElement->removeChild($invalidDraft);
	$ruleChoice = $service->ruleSelection($doc,1000,[$v6]);
	$ruleApproval = $ruleChoice['approval']->digest;
	check(array_keys($ruleChoice['approval']->groups) === [$v6] && array_keys($ruleChoice['groups']) === [$v6],'Firewall saw unrelated groups.');
	check($ruleChoice['groups'][$v6]['paths']['wan6']['source'] === 'fe80::1%em1','The consumer lost the observed source zone.');
	$aged = $service->ruleSelection($doc,1009,[$v6],$ruleApproval);
	check(!$aged['groups'][$v6]['members'] && $aged['approval']->digest === $ruleApproval,'Health changed the reviewed membership identity.');
	rejected(fn()=>$service->ruleSelection($doc,1000,[$v6],str_repeat('0',64)));
	rejected(fn()=>$service->ruleSelection($doc,1000,[str_repeat('0',32)]));
	rejected(fn()=>$service->ruleSelection($doc,1000,[$v6,$v6]));
	$original = $text;
	$text = str_replace("\tinet 192.0.2.45/32\n",'',$original);
	check($decision()[$gid]['paths'][$a]['local_address'] === null,'Lost VIP yielded an authorized local endpoint.');
	$text = str_replace("8943<UP,","8942<",$original);
	check($decision()[$gid]['members'] === [] && $decision()[$v6]['members'] === [],'Down interfaces qualified through monitor opt-out.');
	$text = $original;
	$defaults['inet6'] = 'fe80::fe%em1';
	check($decision()[$v6]['members'] === [],'A foreign IPv6 default qualified.');
	$defaults['inet6'] = 'fe80::ff%em1';
	$boot = '124.0';
	check($decision()[$gid]['members'] === ['wan4'],'A prior-boot managed route or VIP retained live authority.');
	$boot = '123.0';
	$changed = array_replace($primary,['description'=>'Reviewed update']);
	GatewayGroups::save($doc,$draft(),$gid,$changed);
	check($status()['pending'] && $decision()[$gid]['members'] === [$a],'Unsaved generation leaked into approved decisions.');
	$next = $apply();
	check($next['approved'] !== $published['approved'],'Changed policy retained its old digest.');
	$rolled = $service->rollback($doc,$next['revision']);
	check($rolled['approved'] === $published['approved'] && $rolled['revision'] !== $published['revision'] && $rolled['pending'],'Rollback rewrote the draft or lost ABA protection.');
	rejected(fn()=>$service->rollback($doc,$published['revision']));
	$recovered = new GatewayGroupActivation($store,$dir,$interfaces,$source,static fn():string=>'123.0');
	check($recovered->status($doc) === $rolled,'Restart lost the durable approval generation.');
	GatewayGroups::save($doc,$draft(),$gid,$primary);
	GatewayGroups::remove($doc,$draft(),$v6);
	$receipt->save(['boot'=>'122.0','active'=>$active,'previous'=>null,'owned'=>[],'pending'=>null]);
	$withdrawn = $apply();
	check(!isset($decision()[$v6]) && $decision()[$gid]['members'] === ['wan4'],'Withdrawal reapproved a retired source.');
	rejected(fn()=>$service->rollback($doc,$withdrawn['revision']));
	$receipt->save(['boot'=>$boot,'active'=>$active,'previous'=>null,'owned'=>[],'pending'=>null]);
	check($authorities[0] === hash_file('sha256',$dir.'/static-route-ownership.json')
		&& $authorities[1] === hash_file('sha256',$dir.'/virtual-ip-ownership.json'),'Group operations changed another native receipt.');
	$journalPath = $dir.'/gateway-group-approval.json';
	$bytes = file_get_contents($journalPath);
	PrivateFile::replace($journalPath,str_replace('"sequence":4','"sequence":400',$bytes));
	rejected($status);
	PrivateFile::replace($journalPath,$bytes);
	chmod($journalPath,0644);
	rejected($decision);
} finally {
	foreach (glob($dir.'/*') as $file) unlink($file);
	rmdir($dir);
}
echo "Verified approved status rows, distinct missing/stale and measured states, scoped IPv6 sources, trigger selection and draft confidentiality.\n";
echo "Gateway group candidate, current owners, loss of local endpoint, IPv6 zone/source, FIB drift, atomic rollback, stale CAS and safe withdrawal passed.\n";
