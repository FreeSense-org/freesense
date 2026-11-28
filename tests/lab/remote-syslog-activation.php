<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\{ConfigurationStore,PrivateFile};
use FreeSense\Network\Diagnostics\DiagnosticSources;
use FreeSense\System\RemoteSyslog;

require '/usr/local/FreeSense/autoload.php';

function assertCase(bool $value, string $message): void {
	if (!$value) throw new RuntimeException($message);
}
function runCase(array $command, bool $expectSuccess = true): string {
	$proc = proc_open($command, [0 => ['file','/dev/null','r'], 1 => ['pipe','w'], 2 => ['redirect',1]], $pipes);
	$text = stream_get_contents($pipes[1]); fclose($pipes[1]);
	$exit = proc_close($proc);
	assertCase($expectSuccess === ($exit === 0), implode(' ',$command) . " exit=$exit output=" . trim($text));
	return trim($text);
}
function daemonPid(): int {
	clearstatcache(true);
	$value = @file_get_contents('/var/run/syslog.pid');
	assertCase(is_string($value) && ctype_digit(trim($value)), 'Stock syslog PID missing.');
	return (int)trim($value);
}
function nativeView(string $phase): void {
	$pid = daemonPid();
	$summary = ['pid'=>$pid, 'command'=>runCase(['/bin/ps','-p',(string)$pid,'-o','command='])];
	foreach (['-u','-46'] as $mode) {
		$rows = explode("\n",runCase(['/usr/bin/sockstat',$mode,'-n']));
		$summary[$mode] = array_values(array_filter($rows,static fn(string $row): bool =>
			preg_match('/^\S+\s+syslogd\s+'. $pid .'\s/',$row) === 1));
	}
	echo $phase,' ',json_encode($summary,JSON_THROW_ON_ERROR),"\n";
}
function traffic(string $id, ?string $endpoint = null, bool $all = false, ?string $source = null): void {
	$client = stream_socket_client('udg:///var/run/log',$errno,$error,1.0);
	assertCase((bool)$client,'Stock local logging socket unavailable.');
	foreach (['filter'=>[134,'filterlog'],'ordinary'=>[29,'fsnotice']] as $tag=>[$priority,$program]) {
		$line = "<$priority>".date('M d H:i:s')." $program: FSCASE-$id-$tag";
		assertCase(fwrite($client,$line) === strlen($line),'Short local log submission.');
	}
	fclose($client);
	usleep(300000);
	foreach (['filter','ordinary'] as $tag) assertCase(str_contains(file_get_contents('/var/log/appliance.log'),"FSCASE-$id-$tag"),"Local log did not receive $id/$tag.");
	assertCase(str_contains(file_get_contents('/var/log/filter.log'),"FSCASE-$id-filter"),'Normal firewall log delivery was lost.');
	$wanted = $endpoint === null ? [] : ($all ? ['filter','ordinary'] : ['filter']);
	$seen = [];
	foreach (file('/receipts/packets',FILE_IGNORE_NEW_LINES) as $line) {
		[$batch,$tag,$actual,$from] = json_decode($line,true,flags:JSON_THROW_ON_ERROR);
		if ($batch !== $id) continue;
		assertCase($actual===$endpoint && ($source === null || $source === $from),"Unexpected confirmed remote endpoint/source for $id.");
		$seen[] = $tag;
	}
	sort($seen);
	assertCase($seen === $wanted,"Wrong remote delivery for $id: ".json_encode($seen));
	echo "$id local-both, filter-log, remote=",json_encode($seen),"\n";
}

function reviewed(ConfigurationStore $store, bool $enable, string $endpoint, string $source, string $family, string $category): string {
	return $store->editDocument(static function (DOMDocument $doc) use ($enable,$endpoint,$source,$family,$category): string {
		$settings = ['enable'=>$enable,'servers'=>[$endpoint],'sourceip'=>$source,'ipproto'=>$family,'contents'=>[$category]];
		$live = (new DiagnosticSources())->bindings($doc,true);
		return RemoteSyslog::replace($doc,RemoteSyslog::draft($doc)['revision'],$settings,$live)['revision'];
	});
}
function lifecycle(string ...$arguments): array {
	$output = runCase(['/usr/local/sbin/freesense-remote-syslog',...$arguments]);
	$data = json_decode($output,true,flags:JSON_THROW_ON_ERROR);
	assertCase(is_array($data),'Expected the product CLI status object.');
	return $data;
}
function confirm(array $status, ?string $active = null): string {
	$id = $status['active'] ?? null;
	assertCase(in_array($status['state'] ?? '', ['active','disabled'],true) && is_string($id) && preg_match('/^[0-9a-f]{64}$/D',$id) && ($active === null || $active === $id),
		'Confirmed active approval did not match. '.json_encode($status));
	return $id;
}
function pulseRun(string $name, Closure $change): void {
	$worker=proc_open([PHP_BINARY,__FILE__,'pulse',$name],[0=>['file','/dev/null','r'],1=>['pipe','w'],2=>['redirect',1]],$pipes);
	for ($i=0;$i<80 && !is_file("/case/$name.ready");++$i) usleep(10000);
	assertCase(is_file("/case/$name.ready"),'The synthetic local logger did not start.');
	usleep(100000);
	try { $change(); } finally { touch("/case/$name.done"); }
	$output = stream_get_contents($pipes[1]); fclose($pipes[1]);
	assertCase(proc_close($worker)===0,'The local logger probe failed.');
	usleep(100000);
	$sent=json_decode($output,true,flags:JSON_THROW_ON_ERROR);
	preg_match_all('/FSPULSE-'.$name.'-([0-9]+)/',file_get_contents('/var/log/appliance.log'),$matched);
	$missing=array_values(array_diff($sent['ack'],$matched[1]));
	echo "$name ",json_encode(['socket_accepted'=>count($sent['ack']),'socket_unavailable'=>$sent['refused'],'accepted_missing_from_local'=>count($missing)]),"\n";
	assertCase($sent['ack'] && !array_diff($matched[1],$sent['ack']),'The synthetic local logger probe was inconclusive.');
	if ($name === 'samebind') assertCase(!$missing && $sent['refused']===0,'In-place reload interrupted local logs.');
}

[$script,$mode,$device] = $argv;
assertCase(PHP_VERSION === '8.6.0' && PHP_OS === 'FreeBSD','Fixture requires the native PHP final runtime.');
assertCase(runCase(['/sbin/sysctl','-n','security.jail.jailed']) === '1','This fixture requires a jail.');
if ($mode === 'pulse') {
	assertCase(in_array($device,['samebind','rebind'],true),'Invalid logging probe.');
	touch("/case/$device.ready");
	$ack=[]; $refused=0; $started=microtime(true);
	for ($i=0;!is_file("/case/$device.done") && microtime(true)-$started<30;++$i) {
		$s=@stream_socket_client('udg:///var/run/log',$number,$error,.05);
		$tag="<29>".date('M d H:i:s')." fspulse: FSPULSE-$device-$i";
		if ($s && @fwrite($s,$tag)===strlen($tag)) $ack[]=$i; else ++$refused;
		if ($s) fclose($s);
		usleep(10000);
	}
	echo json_encode(['ack'=>$ack,'refused'=>$refused],JSON_THROW_ON_ERROR); exit(0);
}
runCase(['/etc/rc.d/syslogd','onestart']);
nativeView('stock-default');
traffic('stock');
if ($mode === 'stock') {
	$proof = '/var/run/freesense-remote-syslog/proof';
	mkdir(dirname($proof),0700); touch($proof);
	$conf = '/usr/local/etc/syslog.d/native-fixture.conf';
	file_put_contents($conf,"!*\nlocal7.debug\t$proof\n!*\n!filterlog\n*.*\t@192.0.2.20:7514\n!*\n");
	runCase(['/etc/rc.d/syslogd','onereload']);
	usleep(250000);
	echo "Native fstat: ",runCase(['/usr/bin/fstat','-p',(string)daemonPid(),$proof]),"\n";
	traffic('reloaded','udp://192.0.2.20:7514');
	$wait=microtime(true);
	$proc=proc_open(['/usr/bin/timeout','-k','1','3','/etc/rc.d/syslogd','restart'],
		[0=>['file','/dev/null','r'],1=>['file','/case/timeout.trace','w'],2=>['redirect',1]],$pipes);
	$exit=proc_close($proc);
	echo 'Stock timeout process-tree mode ',json_encode(['exit'=>$exit,'elapsed'=>microtime(true)-$wait,'pidfile'=>is_file('/var/run/syslog.pid')]),"\n";
	runCase(['/usr/bin/timeout','-f','-k','2','5','/etc/rc.d/syslogd',is_file('/var/run/syslog.pid')?'restart':'start']);
	traffic('foreground','udp://192.0.2.20:7514');
	runCase(['/etc/rc.d/syslogd','onestop']);
	exit(0);
}

$store=new ConfigurationStore('/cf/conf/freesense');
assertCase(preg_match('/^epair[0-9]+a$/D',$device)===1,'Unexpected appliance fixture link.');
$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>'.$device.'</if><ipaddr>192.0.2.10</ipaddr><subnet>24</subnet>'
	.'<ipaddrv6>2001:db8:54::10</ipaddrv6><subnetv6>64</subnetv6></lan></interfaces></freesense>');
$stock=daemonPid();
$first=reviewed($store,true,'192.0.2.20:7514','','ipv4','filter');
$one=confirm(lifecycle('apply',$first));
assertCase(daemonPid()===$stock,'The first default-source generation unnecessarily replaced the stock daemon.');
traffic('first','udp://192.0.2.20:7514');
$second=reviewed($store,true,'192.0.2.20:7516','','ipv4','all');
runCase(['/usr/local/sbin/freesense-remote-syslog','apply',$first],false);
assertCase(confirm(lifecycle('status'))===$one,'Stale apply changed the active receipt.');
pulseRun('samebind',static function () use ($second): void { confirm(lifecycle('apply',$second)); });
assertCase(daemonPid()===$stock,'Same-bind transfer replaced the logger.');
traffic('selected','udp://192.0.2.20:7516',true);
$ipv4=reviewed($store,true,'192.0.2.20:7514','lan','ipv4','filter');
pulseRun('rebind',static function () use ($ipv4): void { confirm(lifecycle('apply',$ipv4)); });
$four=confirm(lifecycle('status'));
assertCase(daemonPid()!==$stock,'Explicit IPv4 source did not replace the stock binding.');
nativeView('bound-ipv4'); traffic('bound4','udp://192.0.2.20:7514',false,'192.0.2.10:514');

$include='/usr/local/etc/syslog.d/freesense-remote.conf';
$owned=file_get_contents($include); $v4pid=daemonPid();
$volatile='/var/run/freesense-remote-syslog';
$fourCurrent=file_get_contents("$volatile/current.json");
$fourProof=file_get_contents("$volatile/proof");
file_put_contents($include,$owned."# independently modified fixture include\n");
$foreign=file_get_contents($include);
assertCase(lifecycle('status')['state']==='drift','Status did not identify a changed logger include.');
$next=reviewed($store,true,'[2001:db8:54::20]:7515','lan','ipv6','filter');
runCase(['/usr/local/sbin/freesense-remote-syslog','apply',$next],false);
assertCase(daemonPid()===$v4pid && file_get_contents($include)===$foreign,'An independently modified include or stock daemon was replaced.');
file_put_contents($include,$owned);
confirm(lifecycle('status'),$four);

// FreeBSD permits UDP/514 sharing. Inject a deterministic failure in the private jail's rc settings:
// the unmodified stock binary must stop the previous PID and reject this option only for the proposed family.
$fault='/usr/local/etc/rc.conf.d/syslogd/zz-fixture-failed-start';
file_put_contents($fault,"case \" \$syslogd_flags \" in *' -6 '*) syslogd_flags=\"\$syslogd_flags --fixture-invalid-start\";; esac\n");
try {
	$refused=runCase(['/usr/local/sbin/freesense-remote-syslog','apply',$next],false);
	echo "Rejected stock start: $refused\n";
	confirm(lifecycle('status'),$four);
	assertCase(daemonPid()!==$v4pid && file_get_contents($include)===$owned,'Failed stock start did not replace the failed process with the exact prior drop-in.');
	traffic('recovered4','udp://192.0.2.20:7514',false,'192.0.2.10:514');
} finally { unlink($fault); }

$six=confirm(lifecycle('apply',$next)); nativeView('bound-ipv6');
traffic('bound6','udp://[2001:db8:54::20]:7515',false,'[2001:db8:54::10]:514');
$disabled=reviewed($store,false,'[2001:db8:54::20]:7515','lan','ipv6','filter');
$off=confirm(lifecycle('apply',$disabled)); traffic('disabled');
confirm(lifecycle('rollback',$off),$six);
traffic('rolledback','udp://[2001:db8:54::20]:7515',false,'[2001:db8:54::10]:514');
assertCase(RemoteSyslog::draft($store->document())['revision']===$disabled,'Rollback replaced the saved draft.');

runCase(['/etc/rc.d/syslogd','onestop']);
$volatile='/var/run/freesense-remote-syslog';
foreach (['current.json','proof','service.lock','transition.lock'] as $name) if (is_file("$volatile/$name")) unlink("$volatile/$name");
assertCase(rmdir($volatile),'Unexpected volatile state artifact.');
runCase(['/etc/rc.d/syslogd','onestart']);
traffic('coldlocal');
assertCase(!str_contains(file_get_contents($include),'@'),'Stock rc forwarded before the cold policy owner ran.');
runCase(['/usr/local/etc/rc.d/freesense_remote_syslog','onestart']);
confirm(lifecycle('status'),$six); traffic('coldconfirmed','udp://[2001:db8:54::20]:7515',false,'[2001:db8:54::10]:514');
assertCase(RemoteSyslog::draft($store->document())['revision']===$disabled,'Cold replay applied an unapproved edit.');

// Simulate the durable and volatile bytes left by an interrupted transition, with no live transition-lock owner.
$journalPath=$store->directory.'/remote-syslog.json';
$committed=json_decode(file_get_contents($journalPath),true,flags:JSON_THROW_ON_ERROR);
runCase(['/etc/rc.d/syslogd','onestop']);
$pending=$committed;
$pending['pending']=json_decode($fourCurrent,true,flags:JSON_THROW_ON_ERROR)['generation'];
PrivateFile::replace($journalPath,json_encode($pending,JSON_THROW_ON_ERROR)."\n");
PrivateFile::replace("$volatile/current.json",$fourCurrent); PrivateFile::replace("$volatile/proof",$fourProof);
PrivateFile::replace($include,$owned);
runCase(['/etc/rc.d/syslogd','onestart']);
traffic('abandoned');
assertCase(lifecycle('status')['state']==='pending','The incomplete approval was not reported.');
confirm(lifecycle('start'),$six);
traffic('resumed','udp://[2001:db8:54::20]:7515',false,'[2001:db8:54::10]:514');
assertCase(json_decode(file_get_contents($journalPath),true,flags:JSON_THROW_ON_ERROR)===$committed,'Recovery did not retire only the pending proposal.');

$pidPath='/var/run/syslog.pid';
$prior=daemonPid(); $sameBody=file_get_contents($include);
rename($pidPath,"$pidPath.fixture");
try {
	$refused=runCase(['/usr/local/sbin/freesense-remote-syslog','start'],false);
	echo "Untracked local socket owner: $refused\n";
	assertCase(!file_exists($pidPath) && file_get_contents($include)===$sameBody,'An existing socket owner was replaced.');
	traffic('foreignsocket','udp://[2001:db8:54::20]:7515',false,'[2001:db8:54::10]:514');
} finally { rename("$pidPath.fixture",$pidPath); }
assertCase(daemonPid()===$prior,'Restoring the locked stock PID file changed the owner.');

runCase(['/sbin/ifconfig',$device,'inet6','2001:db8:54::10','-alias']);
runCase(['/etc/rc.d/syslogd','onerestart']);
traffic('lostsource');
$drift=lifecycle('start');
assertCase($drift['active']===$six && $drift['state']==='drift','Missing source was not withdrawn while retaining the approval.');
traffic('withdrawn');
runCase(['/sbin/ifconfig',$device,'inet6','2001:db8:54::10/64','alias']);
for ($i=0;$i<100;++$i) {
	if (!str_contains(runCase(['/sbin/ifconfig',$device]),'tentative')) break;
	usleep(50000);
}
confirm(lifecycle('start'),$six);
traffic('sourceback','udp://[2001:db8:54::20]:7515',false,'[2001:db8:54::10]:514');
runCase(['/etc/rc.d/syslogd','onestop']);
echo "Stock service activation, failed-start restoration, rollback, cold/recovered approval, foreign socket and explicit source ownership verified.\n";
