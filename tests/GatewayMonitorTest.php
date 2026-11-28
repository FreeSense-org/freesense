<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Network\Gateways\GatewayMonitor;
use FreeSense\Network\Routing\StaticRouteReceipt;
use FreeSense\Network\Routing\StaticRouting;

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
function check(bool $ok, string $reason): void { if (!$ok) throw new RuntimeException($reason); }
$doc =
	ConfigurationDocument::parse(
	'<freesense format="2.0"><interfaces><wan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><upstream4>192.0.2.3</upstream4></wan></interfaces></freesense>');
$directory = realpath(sys_get_temp_dir()).'/fs-gateway-'.bin2hex(random_bytes(8));
mkdir($directory,0700);
try {
	$store = new ConfigurationStore($directory);
	$monitor = new GatewayMonitor($store,$directory);
	$rows = static fn(): array => array_column($monitor->status($doc)['gateways'],null,'id');
	$revision = static fn(): string => StaticRouting::draft($doc)['revision'];
	$draft = ['name'=>'Additional','role'=>'wan','address'=>'192.0.2.2','enabled'=>true,'description'=>'Observed peer'];
	$id = StaticRouting::saveGateway($doc,$revision(),null,$draft)['id'];
	check(array_keys($rows()) === ['wan4'], 'Unapproved gateway appeared in the status result.');
	$definitions = StaticRouting::definitions($doc);
	$confirmed = ['definitions'=>$definitions,'routes'=>[],'gateways'=>array_diff_key(StaticRouting::gatewayBindings($doc,$definitions),['wan4'=>true])];
	$receipt = new StaticRouteReceipt($directory);
	$record = ['boot'=>'123.0','active'=>$confirmed,'previous'=>null,'owned'=>[],'pending'=>null];
	$receipt->save($record);
	$key = GatewayMonitor::identity($confirmed['gateways'][$id]);
	$sample = static function (int $at, string $key, mixed $metrics) use ($directory,$id): void {
		PrivateFile::replace("$directory/sample.json", json_encode(['at'=>$at,'entries'=>[$id=>['key'=>$key,'metrics'=>$metrics]]],JSON_THROW_ON_ERROR));
	};
	check($rows()[$id]['state'] === 'unavailable' && $rows()['wan4']['default'], 'Stopped monitor or default identity was misreported.');
	foreach ([[[0,0,0],'pending'],[[200000,200,10],'online'],[[200001,200,1],'degraded'],[[10000,50,11],'degraded'],
		[[500001,100,0],'down'],[[500000,100,20],'degraded'],[[0,0,100],'down'],[[4,0,110],'unavailable']] as [$metrics,$expected]) {
		$sample(time(),$key,$metrics);
		$row = $rows()[$id];
		check($row['state'] === $expected && $row['description'] === 'Observed peer' && !$row['default'], 'Native units, threshold or gateway identity changed.');
		if ($metrics[2] === 100) check($row['latency_ms'] === null && $row['loss_percent'] === 100,'No-reply result reported a successful latency.');
	}
	foreach ([[time()-15,$key],[time()+15,$key],[time(),str_repeat('0',64)]] as [$at,$identity]) {
		$sample($at,$identity,[100,40,0]);
		check($rows()[$id]['state'] === 'unavailable','Accepted a stale, future or unrelated observation.');
	}
	StaticRouting::saveGateway($doc,$revision(),$id,$draft + ['monitor_disabled'=>true]);
	StaticRouting::saveGateway($doc,$revision(),$id,$draft);
	check(StaticRouting::definitions($doc)['gateways'][0]['monitor_disabled'] === true,'A partial edit re-enabled monitoring.');
	$sample(time(),$key,[280,30,0]);
	check($rows()[$id]['state'] === 'online', 'A pending draft suppressed the approved monitor.');
	$record['active']['definitions'] = StaticRouting::definitions($doc);
	$receipt->save($record);
	check($rows()[$id]['state'] === 'disabled', 'An old sample overrode an approved opt-out.');
	StaticRouting::saveGateway($doc,$revision(),$id,$draft + ['monitor_disabled'=>false]);
	check(!isset(StaticRouting::definitions($doc)['gateways'][0]['monitor_disabled']), 'Explicit resume failed.');
	$record['active'] = $confirmed;
	$receipt->save($record);
	$instant=time();
	$readHistory = static fn(): array => $monitor->historyInputs($doc,$instant);
	foreach ([
		[$instant,'192.0.2.1',$key,[1500,500,0],[1.5,0.5,0]], [$instant,'192.0.2.1',$key,[0,0,100],[null,null,100]],
		[$instant,'192.0.2.1',$key,[0,0,0],null], [$instant,'192.0.2.9',$key,[1500,500,0],null],
		[$instant-9,'192.0.2.1',$key,[1500,500,0],null], [$instant+1,'192.0.2.1',$key,[1500,500,0],null],
		[$instant,'192.0.2.1',str_repeat('c',64),[1500,500,0],null],
	] as [$at,$source,$identity,$metrics,$expected]) {
		PrivateFile::replace("$directory/sample.json",json_encode(['at'=>$at,'entries'=>[$id=>['key'=>$identity,'source'=>$source,'metrics'=>$metrics]]]));
		check($readHistory()[$id]['metrics']===$expected,'A stale or source-mismatched observation entered gateway history.');
	}
	$doc->getElementsByTagName('if')->item(0)->textContent='em2';
	check(!isset($readHistory()[$id]),'A historical gateway inherited a retired physical link.');
	check($rows()[$id]['state'] === 'unavailable', 'A retired gateway binding inherited an old observation.');
} finally {
	foreach (glob($directory.'/*') as $file) unlink($file);
	rmdir($directory);
}
echo "Gateway status honors approved bindings, timing, latency and loss, individual opt-outs and scoped catalog edits.\n";
