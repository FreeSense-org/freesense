<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Routing\NativeStaticRoutes;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Routing\StaticRouteReceipt;
use FreeSense\Network\Routing\StaticRouteService;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\System\CommandOutput;

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
require_once __DIR__.'/FakeSystemFacts.php';
require_once __DIR__.'/FakeNetworkFacts.php';
function check(bool $ok,string $msg): void { if (!$ok) throw new LogicException($msg); }
function refused(callable $op): void {
	try { $op(); } catch (DomainException|InvalidArgumentException|RuntimeException) { return; }
	throw new LogicException('Expected a refused route operation.');
}
$doc = ConfigurationDocument::parse('<freesense format="2.0"><interfaces>'
	. '<lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<wan><enable/><if>em1</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet><upstream4>198.51.100.9</upstream4></wan>'
	. '<opt1><enable/><if>em2</if><ipaddr>203.0.113.1</ipaddr><subnet>24</subnet></opt1></interfaces></freesense>');
$revision = fn(): string => StaticRouting::draft($doc)['revision'];
$gateway = static fn(string $name,string $role,string $address):array=>compact('name','role','address')+['enabled'=>true];
$gw1 = $gateway('GatewayA','wan','198.51.100.2');
$gw2 = $gateway('GatewayB','opt1','203.0.113.2');
$a = StaticRouting::saveGateway($doc,$revision(),null,$gw1)['id'];
$b = StaticRouting::saveGateway($doc,$revision(),null,$gw2)['id'];
$route = static fn(string $destination,string $gateway):array=>compact('destination','gateway')+['enabled'=>true];
$firstRoute = '10.66.72.0/26';
$secondRoute = '10.66.73.99/32';
$r1 = StaticRouting::saveRoute($doc,$revision(),null,$route($firstRoute,$a))['id'];
$r2 = StaticRouting::saveRoute($doc,$revision(),null,$route($secondRoute,$a))['id'];
$dir = realpath(sys_get_temp_dir()).'/fs-route-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
try {
	$addresses = ['em0'=>'192.0.2.1','em1'=>'198.51.100.1','em2'=>'203.0.113.1'];
	$interfaces = IfconfigFixture::collector(static function () use (&$addresses): string {
		$text = '';
		foreach ($addresses as $device=>$address) $text .= "$device: flags=8843<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500\n\tinet $address/24\n";
		return $text;
	});
	$table = []; $next = 15; $failed = null; $writes = []; $delays = 0;
	$command = static function (array $argv) use (&$table,&$next,&$writes,&$failed,&$addresses): CommandOutput {
		$result = static fn(string $s=''):CommandOutput=>new CommandOutput(0,$s);
		check($argv[0] !== '/usr/bin/netstat','The native route reader must not run netstat.');
		check($argv[0] === '/sbin/route' && array_slice($argv,-2) === ['-fib','0'] && $argv[2] !== 'get','Unexpected FIB command.');
		$dest = $argv[5] . ($argv[4] === '-host' ? '/32' : '');
		check($dest !== 'default' && !str_ends_with($dest,'/0'),'Attempted to mutate the default.');
		$writes[] = [$argv[2],$dest];
		if ($failed === $dest) { $failed = null; return new CommandOutput(1,''); }
		if ($argv[2] === 'delete') unset($table[$dest]);
		else {
			$flags = ['up','gateway','static','proto1','proto2'];
			if ($argv[4] === '-host') $flags[] = 'host';
			$table[$dest] = ['destination'=>$argv[5],'gateway'=>$argv[6],'interface-name'=>$argv[8],'flags_pretty'=>$flags,
				'nhop-kidx'=>++$next,'metric'=>1,'weight'=>1];
		}
		return $result();
	};
	$net = new FakeNetworkFacts();
	$net->routeResolver = static function (string $family, ?int $fib) use (&$addresses,&$table): array {
		check($family === 'inet' && $fib === 0, 'Next-hop lookups must read IPv4 FIB 0.');
		$direct = static fn(string $destination, int $prefix, string $device): array => ['destination' => $destination, 'prefix' => $prefix, 'gateway' => 'link#1',
			'flags' => ['U'], 'interface' => $device, 'mtu' => 0, 'weight' => 1, 'expire' => 0];
		$other = isset($addresses['em2']) ? 'em2' : 'em3';
		$letters = ['up'=>'U','gateway'=>'G','static'=>'S','proto1'=>'1','proto2'=>'2','host'=>'H'];
		$owned = [];
		foreach ($table as $key=>$row) {
			[$address,$prefix] = explode('/',$key,2);
			$owned[] = ['destination'=>$address,'prefix'=>(int)$prefix,'gateway'=>$row['gateway'],'flags'=>array_map(static fn(string $n): string => $letters[$n],$row['flags_pretty']),
				'interface'=>$row['interface-name'],'mtu'=>0,'weight'=>$row['weight'],'expire'=>0,'metric'=>$row['metric'],'nhop'=>0,'nhop_kidx'=>$row['nhop-kidx']];
		}
		$default = ['destination'=>'0.0.0.0','prefix'=>0,'gateway'=>'198.51.100.9','flags'=>['U','G','S'],'interface'=>'em1','mtu'=>0,'weight'=>1,
			'expire'=>0,'metric'=>1,'nhop'=>0,'nhop_kidx'=>1];
		return [$default, $direct('198.51.100.0', 24, 'em1'), $direct('0.0.0.0', 1, $other), $direct('128.0.0.0', 1, $other), ...$owned];
	};
	$system = new FakeSystemFacts(['net.route.algo.fib_max_sync_delay_ms' => 1000]);
	$pause = static function(int $microseconds) use (&$delays): void { check($microseconds <= 1001000, 'Unbounded data-plane wait.'); $delays++; };
	$epoch = '100.1';
	$svc = new StaticRouteService(new ConfigurationStore($dir),new NativeStaticRoutes($command,$interfaces,$pause,$net,$system),
		static function () use (&$epoch):string{return $epoch;});
	$receipt = new StaticRouteReceipt($dir);
	refused(fn()=>$svc->apply($doc,$revision(),'routes'));
	$gatewayReview = $svc->apply($doc,$revision(),'gateways');
	check(!isset($gatewayReview['routes']) && !$writes,'Gateway approval must not release unreviewed routes.');
	$epoch = '100.2';
	$svc->apply($doc,$revision(),'gateways');
	check($receipt->read()['boot'] === $epoch && !$writes,'An idempotent gateway-only approval failed to restore its boot receipt.');
	$one = $svc->apply($doc,$revision(),'routes');
	check(count($table) === 2 && $delays === 1,'Both routes require one bounded FIB synchronization wait.');
	$svc->apply($doc,$revision(),'routes');
	check(count($writes) === 2 && $delays === 1,'No-op apply touched the live table or slept.');
	StaticRouting::saveRoute($doc,$revision(),$r1,$route($firstRoute,$b));
	check($svc->status('routes',$doc)['pending'] && !$svc->status('gateways',$doc)['pending'], 'Pending status disclosed unexplained cross-area changes.');
	check($svc->apply($doc,$revision(),'gateways')['active'] === $one['active'],'Applied a hidden route edit through gateway review.');
	$two = $svc->apply($doc,$revision(),'routes');
	check($table[$firstRoute]['gateway'] === $gw2['address'] && $writes[2] === ['change',$firstRoute],'Switch must atomically change the owned route.');
	refused(fn()=>$svc->rollback($doc,$two['active'],'gateways'));
	check($svc->rollback($doc,$two['active'],'routes')['active'] === $one['active'],'Scoped rollback did not restore the previous settings.');
	StaticRouting::saveRoute($doc,$revision(),$r2,$route($secondRoute,$b));
	$failed = array_keys($table)[1];
	$beforeFailure = count($writes);
	refused(fn()=>$svc->apply($doc,$revision(),'routes'));
	check(count($writes) > $beforeFailure + 1 && $svc->status()['active'] === $one['active'] && $table[$firstRoute]['gateway'] === $gw1['address']
		&& $table[$secondRoute]['gateway'] === $gw1['address'],'A partial native error did not restore the confirmed batch.');
	// Simulate a crash after native deletion but before its receipt checkpoint. Boot restores only the prior generation.
	$record = $receipt->read(); $record['pending']=['before'=>$record['owned'][$firstRoute],'after'=>null];
	$receipt->save($record); unset($table[$firstRoute]); $svc->start($doc);
	check($table[$firstRoute]['gateway'] === $gw1['address'] && $receipt->read()['pending'] === null,'Interrupted removal did not recover.');
	$oldCount=count($writes); $foreign=$table[$firstRoute]; $table[$firstRoute]['flags_pretty']=['up','gateway','static'];
	refused(fn()=>$svc->apply($doc,$revision(),'routes'));
	check(count($writes) === $oldCount && $table[$firstRoute]['flags_pretty'] === ['up','gateway','static'],'Foreign route changed.');
	$table[$firstRoute]=$foreign;
	$addresses['em3']='10.66.72.15';
	refused(fn()=>$svc->apply($doc,$revision(),'routes'));
	unset($addresses['em3']);
	$epoch='101.0';
	refused(fn()=>$svc->start($doc));
	check(count($writes) === $oldCount,'Readopted old-boot ownership without a clean FIB.');
	$table=[]; $svc->start($doc);
	check($table[$firstRoute]['gateway'] === $gw1['address'] && $table[$secondRoute]['gateway'] === $gw1['address'],'New kernel replay activated draft routes.');
	$xpath = new DOMXPath($doc); $xpath->query('/freesense/interfaces/opt1/if')->item(0)->textContent='em3';
	$addresses['em3']=$addresses['em2']; unset($addresses['em2']);
	refused(fn()=>$svc->apply($doc,$revision(),'routes'));
	check($svc->status('gateways',$doc)['pending'],'Unused gateway interface drift was missed.');
	$svc->apply($doc,$revision(),'gateways');
	$valid = $receipt->read();
	$invalid = $valid;
	$invalid['active']['routes'][$r1]['gateway'] = '198.51.100.7';
	$receipt->save($invalid);
	refused(fn()=>$receipt->read());
	$receipt->save($valid);

	// A disabled route can be saved in draft, but cannot approve a gateway behind the other owner's back.
	$new = StaticRouting::saveGateway($doc,$revision(),null,$gateway('GatewayC','wan','198.51.100.3'))['id'];
	$disabled = StaticRouting::saveRoute($doc,$revision(),null,['enabled'=>false] + $route('10.88.1.0/24',$new))['id'];
	$before = count($writes);
	refused(fn()=>$svc->apply($doc,$revision(),'routes'));
	check(count($writes) === $before && $receipt->read() === $valid,'A disabled reference approved an unrelated gateway draft.');
	// Previously issued receipts could contain that disabled row. Replay their enabled routes and allow repair.
	$oldReceipt = $valid;
	$oldReceipt['active']['definitions']['routes'][] = array_column(StaticRouting::definitions($doc)['routes'],null,'id')[$disabled];
	$receipt->save($oldReceipt);
	check($svc->status('routes',$doc)['pending'], 'An unresolved historical reference did not prompt review.');
	unset($table[$firstRoute]);
	$svc->start($doc);
	check($table[$firstRoute]['gateway'] === $gw1['address'], 'An inert historical reference blocked replay of a confirmed route.');
	StaticRouting::removeRoute($doc,$revision(),$disabled);
	$repaired = $svc->apply($doc,$revision(),'routes');
	check(!$repaired['can_rollback'], 'Rollback would reintroduce an unapproved disabled reference.');
	StaticRouting::removeGateway($doc,$revision(),$new);

	// Both versions have the same route definitions. Only the routes owner can restore a changed built-in next hop.
	StaticRouting::saveRoute($doc,$revision(),$r1,$route($firstRoute,'wan4'));
	$builtin = $svc->apply($doc,$revision(),'routes');
	$upstream = $xpath->query('/freesense/interfaces/wan/upstream4')->item(0);
	$upstream->textContent = '198.51.100.8';
	$changedBuiltin = $svc->apply($doc,$revision(),'routes');
	$upstream->textContent = '198.51.100.9';
	check(!$svc->status('gateways')['can_rollback'] && $svc->status('routes')['can_rollback'],'Rollback crossed a routing permission area.');
	refused(fn()=>$svc->rollback($doc,$changedBuiltin['active'],'gateways'));
	check($svc->rollback($doc,$changedBuiltin['active'],'routes')['active'] === $builtin['active'],'Routes owner could not restore the approved built-in gateway.');

	// Disabling the last route on a retired interface still withdraws the owned entry.
	$opt = $xpath->query('/freesense/interfaces/opt1')->item(0);
	$opt->parentNode->removeChild($opt);
	unset($addresses['em3']);
	StaticRouting::saveRoute($doc,$revision(),$r2,['enabled'=>false] + $route($secondRoute,$b));
	$svc->apply($doc,$revision(),'routes');
	check(!isset($table[$secondRoute]) && $table[$firstRoute]['gateway'] === '198.51.100.9','Withdrawal required the retired gateway to be online.');

	$invalid=$receipt->read(); $invalid['active']['routes'][$r1]['destination']='0.0.0.0/0';
	$receipt->save($invalid);
	refused(fn()=>$receipt->read());
} finally {
	foreach (glob($dir.'/*') as $file) unlink($file);
	rmdir($dir);
}
echo "Static routing scoped approval, native ownership, atomic replacement, synchronization, crash and boot recovery passed.\n";
