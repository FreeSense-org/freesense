<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Routing\GatewayStatusView;

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
$store=new ConfigurationStore(rtrim(sys_get_temp_dir(),'/'));
$doc=ConfigurationDocument::parse('<freesense format="2.0"/>');
$callCount=0;
$reader=static function() use (&$callCount): array {
	++$callCount;
	$common=['role'=>'wan','device'=>'em0','family'=>4,'description'=>'test','default'=>false,'gateway'=>'192.0.2.1','monitor'=>'192.0.2.1',
		'latency_ms'=>null,'deviation_ms'=>null,'loss_percent'=>null];
	return ['gateways'=>[['id'=>'wan4','name'=>'Office','state'=>'online','reason'=>'Healthy','latency_ms'=>0.3,'loss_percent'=>0.0,'default'=>true]+$common,
		['id'=>str_repeat('a',32),'name'=>'Spare','state'=>'disabled','reason'=>'Monitoring disabled']+$common],'sampled_at'=>1234];
};
$snapshot=static fn(string $query,?Closure $read=null)=>GatewayStatusView::snapshot($store,$doc,GatewayStatusView::PATH.$query,$read??$reader)->packet();
foreach ([['?state=bogus',422],['?filter=un%00trusted',422],['?state=down&state=online',400],['?secret=test',400]] as [$query,$status]) {
	if ($snapshot($query)['status']!==$status || $callCount!==0) throw new RuntimeException('The query reached the monitor before validation.');
}
$view=$snapshot('?state=online&filter=office')['body']['data'];
if ($view['total']!==2 || $view['counts']['disabled']!==1 || count($view['gateways'])!==1
	|| $view['gateways'][0]['loss_percent']!==0.0 || $view['gateways'][0]['default']!==true || $view['sampled_at']!==1234) {
	throw new RuntimeException('Incorrect filtered gateway status.');
}
$unmonitored=$snapshot('?filter=spare')['body']['data']['gateways'];
if ($unmonitored[0]['latency_ms']!==null || $unmonitored[0]['state']!=='disabled' || $callCount!==2) throw new RuntimeException('Missing readings were reported as measured.');
$failed=$snapshot('',static function(): never {throw new RuntimeException('Private native trace');});
if ($failed['status']!==503 || str_contains(json_encode($failed),'Private native trace')) throw new RuntimeException('Native failure was not safely projected.');
$hist = static fn(string $suffix,Closure $reader) => GatewayStatusView::history($store,$doc,GatewayStatusView::HISTORY.$suffix,$reader)->packet();
$called=0;
$historyReader=static function(string $range) use (&$called): array {
	++$called; return ['range'=>$range,'step'=>null,'t'=>[],'gateways'=>[]];
};
foreach ([['?range=no',422],['?range=1h&range=7d',400],['?gateway=removed',400],['?range=%GG',400]] as [$query,$status]) {
	checkHistoryResponse($hist($query,$historyReader)['status']===$status && !$called);
}
checkHistoryResponse($hist('',$historyReader)['body']['data']['range']==='1h');
checkHistoryResponse($hist('?range=30d',$historyReader)['body']['data']['range']==='30d');
$unavailable=$hist('',static function(): never {throw new RuntimeException('Private diagnostic.');});
checkHistoryResponse($unavailable['status']===503 && !str_contains(json_encode($unavailable),'Private diagnostic.'));
function checkHistoryResponse(bool $ok): void { if (!$ok) throw new RuntimeException('Wrong gateway history HTTP validation/read contract.'); }
echo "Gateway history authenticated reader contract, default, range errors and unavailable response passed.\n";
echo "Gateway status cumulative counts, filtering, validation and unmeasured metrics passed.\n";

// A browser session with the page privilege and no "REST API access" reads the gateway groups (the API is off).
$directory=sys_get_temp_dir().'/fs-gwsession-'.bin2hex(random_bytes(5));
mkdir($directory,0700);
$accounts=new ConfigurationStore($directory);
$accounts->save('<freesense format="2.0"><system><user><name>viewer</name><uid>2000</uid><priv>page-status-gatewaygroups</priv></user></system></freesense>');
$session=$accounts->editDocument(static fn(DOMDocument $d): array => (new FreeSense\Auth\SessionKeys($directory))->mint($d,'viewer',time()));
$answer=GatewayStatusView::groups($accounts,['HTTP_AUTHORIZATION'=>'Bearer '.$session['token'],'REQUEST_URI'=>GatewayStatusView::GROUP_PATH],
	static fn(): array => ['groups'=>[]])->packet();
foreach (new FilesystemIterator($directory) as $file) unlink($file->getPathname());
rmdir($directory);
if ($answer['status']!==200) throw new RuntimeException('A session without REST API access was refused the gateway groups: '.json_encode($answer));
echo "Gateway group status serves a browser session without REST API access.\n";
