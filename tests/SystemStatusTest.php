<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Http\{DashboardForm,FormError,FormInput,LanManagementRead,ManagementRoute};
use FreeSense\System\{CommandOutput,CpuUsage,SystemStatus};
use FreeSense\Web\DashboardLayout;

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
require_once __DIR__.'/FakeSystemFacts.php';
function checkSystem(bool $condition,string $message): void { if (!$condition) throw new RuntimeException($message); }
$temp = sys_get_temp_dir().'/fs-syswidget-'.bin2hex(random_bytes(8)); mkdir($temp,0700);
try {
	$facts = new FakeSystemFacts(['kern.ostype'=>'FreeBSD','kern.osrelease'=>'15.0-RELEASE','kern.hostname'=>'sensor','hw.machine'=>'amd64',
		'hw.model'=>'Local fixture processor','hw.ncpu'=>2,'machdep.bootmethod'=>'UEFI','dev.cpu.0.freq'=>2200,
			'kern.boottime'=>['sec'=>1700000000,'usec'=>104],'kern.cp_times'=>[80,0,10,10,900,40,0,10,0,950],'hw.pagesize'=>4096,
		'vm.stats.vm.v_page_count'=>1048576,'vm.stats.vm.v_inactive_count'=>262144,'vm.stats.vm.v_laundry_count'=>0,'vm.stats.vm.v_free_count'=>262144]);
	$facts->boot = 1700000000;
	$facts->pagesize = 1024;
	$facts->load = ['one'=>0.52,'five'=>0.41,'fifteen'=>0.35];
	$facts->swap = ['devices'=>2,'pages'=>3000,'used'=>110];
	$reader = new SystemStatus($temp.'/run',$temp,$facts);
	file_put_contents($temp.'/resolv.conf',"search internal.example\nnameserver 192.0.2.53\nnameserver 192.0.2.53\nnameserver 2001:db8::53\nnameserver invalid\n");
	$doc = ConfigurationDocument::parse('<freesense format="2.0"><system><hostname>gate</hostname><domain>example.test</domain><timezone>Etc/UTC</timezone></system></freesense>');
	$info = $reader->info($doc,1700007200,1700000100);
	checkSystem($info['name']==='gate.example.test' && $info['version']===null && $info['uptime_seconds']===7200
		&& $info['dns_servers']===['192.0.2.53','2001:db8::53'] && $info['boot_method']==='UEFI' && !$info['bios']
		&& $info['config_changed']===1700000100 && $info['timezone']==='Etc/UTC','Expected real identity and DNS projections.');
	$first=$reader->live(1700007200);
	checkSystem($first['cpu']['usage']===null && $first['memory']===['used_bytes'=>2147483648,'total_bytes'=>4294967296]
		&& $first['swap']===['total_bytes'=>3072000,'used_bytes'=>112640] && $first['cpu']['load']===[0.52,0.41,0.35],'First reading, memory or swap wrong.');
	$facts->values['kern.cp_times']=[110,0,20,20,950,50,0,20,0,1030];
	$second=$reader->live(1700007205);
	checkSystem($second['cpu']['usage']===35.0 && $second['cpu']['cores']===[50.0,20.0] && $second['cpu']['user']===20.0,'Aggregate and per-core percentages.');
	checkSystem($reader->live(1700007205)===$second,'Concurrent same-second readers need the same measurement.');
	$facts->values['kern.cp_times']=[1,0,1,1,1];
	$facts->swap['used']=3001;
	$facts->values['vm.stats.vm.v_free_count']='unknown';
	$lost=$reader->live(1700007206);
	checkSystem($lost['swap']===null && $lost['memory']===null && $lost['cpu']['usage']===null,'Malformed and reset measurements must stay unavailable.');
	$meter=new CpuUsage($temp.'/run');
	checkSystem($meter->observe('1 1 2 3 4','123.4',90)===null && $meter->observe('2 1 2 3 5','123.4',200)===null,'Expired or rebooted sample.');
	// Values the kernel does not report stay unavailable, never invented.
	$facts->swap=['devices'=>0,'pages'=>0,'used'=>0];
	checkSystem($reader->live(1700007207)['swap']===null,'A machine without swap reports no swap.');
	unset($facts->values['machdep.bootmethod'],$facts->values['hw.ncpu'],$facts->values['hw.model']);
	$bare=$reader->info($doc,1700007200,null);
	checkSystem($bare['boot_method']===null && $bare['cpu_count']===null && $bare['cpu']===null && $bare['uptime_seconds']===7200,'Missing identity values are null.');
	$facts->values=[]; try { $reader->live(100); throw new LogicException('Accepted missing kernel.');
		} catch (RuntimeException $e) { checkSystem($e::class===RuntimeException::class,'Unexpected failure'); }
	$grant = ApiPermission::SystemStatus;
	foreach (['page-system-login-logout','page-dashboard-all','page-all','api-system-read','api-system-write'] as $page) {
		checkSystem($grant->permits([$page],['system:read']),'Missing pinned system/info grant');
		checkSystem(!$grant->permits([$page],['status:read']),'Wrong token area allowed access to system metrics.');
	}
	checkSystem(!$grant->permits(['page-status-interfaces'],['system:read']),'Interface-only reader accepted');
	$schema=DashboardForm::Save->schema();
	$record=['id'=>str_repeat('7',32),'type'=>'system','size'=>'md','collapsed'=>false,'detail'=>'full'];
	$decode=fn(array $item)=>FormInput::read(['CONTENT_TYPE'=>'application/json'],$schema,json_encode(['revision'=>str_repeat('b',64),'widgets'=>[$item]]));
	checkSystem($decode($record)['widgets'][0]===$record,'System row did not round trip.');
	foreach ([$record+['showDown'=>true],array_replace($record,['type'=>'interfaces']),array_replace($record,['detail'=>'invalid'])] as $bad) {
		try { $decode($bad); throw new LogicException('Invalid widget accepted.'); } catch (FormError $error) { checkSystem($error->status===422,'Wrong validation error.'); }
	}
	foreach ([SystemStatus::INFO,SystemStatus::LIVE] as $url) {
		checkSystem(ManagementRoute::resolve($url)->permission()===$grant,'Incorrect system read route.');
		$server=['HTTPS'=>'on','SERVER_ADDR'=>'192.0.2.1','REMOTE_ADDR'=>'192.0.2.2','SERVER_PORT'=>'443','HTTP_HOST'=>'192.0.2.1','REQUEST_URI'=>$url,'REQUEST_METHOD'=>'GET'];
		checkSystem(LanManagementRead::dispatch(LanManagementRead::parameters($server),null,static fn()=>throw new LogicException('Read leaked.'))
			->packet()['status']===403,'Paired transport leaked system metrics.');
	}
	echo "Shared FreeBSD identity, CPU sampling/restart, memory, swap, widget scopes and central validation passed.\n";
} finally {
	foreach (glob($temp.'/run/*') as $file) unlink($file);
	if (is_dir($temp.'/run')) rmdir($temp.'/run');
	unlink($temp.'/resolv.conf'); rmdir($temp);
}
