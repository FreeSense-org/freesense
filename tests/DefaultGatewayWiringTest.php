<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Firewall\Activation\Pfctl;
use FreeSense\Network\Gateways\DefaultGatewayRoute;
use FreeSense\Network\Gateways\DefaultGatewaySelection;
use FreeSense\Network\Gateways\GatewayDownStates;
use FreeSense\Network\Gateways\GatewayGroups;
use FreeSense\Network\Gateways\GatewayMonitor;
use FreeSense\Network\Gateways\GatewayMonitorWorker;
use FreeSense\Network\Interfaces\StaticIpv6;
use FreeSense\Network\Routing\StaticRouteReceipt;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\Network\Interfaces\WanAddress;
use FreeSense\System\CommandOutput;
use FreeSense\System\Misc\MiscSettings;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
require __DIR__.'/FakeNetworkFacts.php';

function wire(bool $ok, string $reason): void { if (!$ok) throw new RuntimeException($reason); }
function wireRefused(callable $call, string $field): void {
	try { $call(); } catch (InvalidField $e) { wire($e->field === $field, "Refused {$e->field} instead of $field: {$e->getMessage()}"); return; }
	throw new RuntimeException("Expected a refusal on $field");
}
function wireThrows(callable $call, string $class = InvalidArgumentException::class): void {
	try { $call(); } catch (Throwable $e) { wire($e instanceof $class, 'Unexpected '.$e::class.': '.$e->getMessage()); return; }
	throw new RuntimeException("Expected $class");
}

$xml = '<freesense format="2.0"><interfaces>'
	.'<lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	.'<wan><enable/><if>em1</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet><upstream4>198.51.100.254</upstream4></wan>'
	.'<opt1><enable/><if>em2</if><ipaddr>203.0.113.1</ipaddr><subnet>24</subnet></opt1>'
	.'</interfaces><system><hostname>fixture</hostname></system></freesense>';
$doc = ConfigurationDocument::parse($xml);
$revision = static fn(): string => StaticRouting::draft($doc)['revision'];
$gw = StaticRouting::saveGateway($doc,$revision(),null,['name'=>'OPT_GW','role'=>'opt1','address'=>'203.0.113.254','enabled'=>true])['id'];
$groupRevision = static fn(): string => GatewayGroups::draft($doc)['revision'];
$group = GatewayGroups::save($doc,$groupRevision(),null,['name'=>'Failover','members'=>[['gateway'=>$gw,'tier'=>1],['gateway'=>'wan4','tier'=>2]]])['id'];
$definitions = StaticRouting::definitions($doc);
$confirmed = ['definitions'=>$definitions,'routes'=>[],'gateways'=>array_diff_key(StaticRouting::gatewayBindings($doc,$definitions),['wan4'=>true])];

// 1. The wanted route: a confirmed named gateway, the first active member of a group, nothing for Automatic or an unusable choice.
wire(DefaultGatewayRoute::targets($doc,$confirmed,[]) === [],'Automatic wants no route.');
StaticRouting::saveDefaults($doc,$revision(),['defaultgw4'=>'OPT_GW']);
wire(DefaultGatewayRoute::targets($doc,$confirmed,[]) === [4=>['gateway'=>'203.0.113.254','device'=>'em2','scoped'=>'203.0.113.254']],'The named gateway is the route.');
wire(DefaultGatewayRoute::targets($doc,StaticRouteReceipt::EMPTY,[]) === [4=>null],'An unconfirmed gateway is not used.');
StaticRouting::saveDefaults($doc,$revision(),['defaultgw4'=>'Failover']);
$paths = [$gw=>['device'=>'em2','gateway'=>'203.0.113.254','source'=>'203.0.113.1','local_address'=>'203.0.113.1'],
	'wan4'=>['device'=>'em1','gateway'=>'198.51.100.254','source'=>'198.51.100.1','local_address'=>'198.51.100.1']];
wire(DefaultGatewayRoute::targets($doc,$confirmed,[$group=>['members'=>[$gw],'paths'=>$paths]])[4]['device'] === 'em2','Tier one of the group is the route.');
wire(DefaultGatewayRoute::targets($doc,$confirmed,[$group=>['members'=>['wan4'],'paths'=>$paths]])[4]['gateway'] === '198.51.100.254','The group fails over to tier two.');
wire(DefaultGatewayRoute::targets($doc,$confirmed,[$group=>['members'=>[],'paths'=>[]]]) === [4=>null]
	&& DefaultGatewayRoute::targets($doc,$confirmed,[]) === [4=>null],'An unavailable or unapproved group keeps the route.');

// 2. Guards: a selected group cannot be removed or change family; a DHCP owner refuses a selection; foreign names are refused.
wireRefused(fn() => GatewayGroups::remove($doc,$groupRevision(),$group),'id');
wireRefused(fn() => GatewayGroups::save($doc,$groupRevision(),$group,['name'=>'Failover','members'=>[['gateway'=>'wan6','tier'=>1]]]),'members');
$dhcp = ConfigurationDocument::parse(str_replace('<ipaddr>198.51.100.1</ipaddr><subnet>24</subnet><upstream4>198.51.100.254</upstream4>','<ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4>',$xml));
StaticRouting::saveGateway($dhcp,StaticRouting::draft($dhcp)['revision'],null,['name'=>'OPT_GW','role'=>'opt1','address'=>'203.0.113.254','enabled'=>true]);
// A DHCP WAN accepts a selected gateway; every DHCP client then takes its address only (dual DHCP WAN failover).
StaticRouting::saveDefaults($dhcp,StaticRouting::draft($dhcp)['revision'],['defaultgw4'=>'OPT_GW']);
wire(DefaultGatewaySelection::owned($dhcp,4) === 'OPT_GW','A DHCP WAN keeps a selected default gateway.');
StaticRouting::saveDefaults($dhcp,StaticRouting::draft($dhcp)['revision'],['defaultgw4'=>'']);
wire(DefaultGatewaySelection::owned($doc,4) === 'Failover' && DefaultGatewaySelection::owned($doc,6) === null,'Owned selection.');
wireThrows(fn() => DefaultGatewaySelection::owned(ConfigurationDocument::parse(
	str_replace('</freesense>','<gateways><defaultgw4>WAN_DHCP</defaultgw4></gateways></freesense>',$xml)),4));

// 3. The WAN owner coexists with a selection on a static WAN: its settings stay valid and the forwarding check accepts the selected route.
wire(WanAddress::validatedSettings($doc)[3] === '198.51.100.254','A static WAN with a selected default gateway is valid.');
wireThrows(fn() => WanAddress::validatedSettings(ConfigurationDocument::parse(
	str_replace('</freesense>','<gateways><defaultgw4>WAN_DHCP</defaultgw4></gateways></freesense>',$xml))));
$dhcpSelected = ConfigurationDocument::parse(str_replace('</freesense>','<gateways><defaultgw4>OPT_GW</defaultgw4></gateways></freesense>',$dhcp->saveXML()));
wire(WanAddress::validatedSettings($dhcpSelected)[3] === 'dhcp','A DHCP WAN with a selected default gateway is valid.');
$facts = new FakeNetworkFacts();
$connected = [['destination'=>'198.51.100.0','prefix'=>24,'gateway'=>'link#2','flags'=>['U'],'interface'=>'em1'],
	['destination'=>'203.0.113.0','prefix'=>24,'gateway'=>'link#3','flags'=>['U'],'interface'=>'em2'],
	['destination'=>'192.0.2.0','prefix'=>24,'gateway'=>'link#1','flags'=>['U'],'interface'=>'em0']];
$default = ['gateway'=>'203.0.113.254','interface'=>'em2'];
$facts->routeResolver = static function (string $family) use (&$default, $connected): ?array {
	if ($family !== 'inet') return [];
	return $default === null ? $connected : [...$connected, ['destination'=>'0.0.0.0','prefix'=>0,'gateway'=>$default['gateway'],
		'flags'=>['U','G','S'],'interface'=>$default['interface']]];
};
$devices = ['em0'=>['inet'=>[['address'=>'192.0.2.1','prefix'=>24]],'flags'=>['UP'],'status'=>'active'],
	'em1'=>['inet'=>[['address'=>'198.51.100.1','prefix'=>24]],'flags'=>['UP'],'status'=>'active'],
	'em2'=>['inet'=>[['address'=>'203.0.113.1','prefix'=>24]],'flags'=>['UP'],'status'=>'active']];
$noCommand = static fn(array $argv): CommandOutput => throw new RuntimeException('No command expected.');
wire(WanAddress::assertReady($doc,$devices,$noCommand,facts:$facts) === null,'Forwarding accepts the route of the selected default gateway.');
$automatic = ConfigurationDocument::parse($xml);
wireThrows(fn() => WanAddress::assertReady($automatic,$devices,$noCommand,facts:$facts),RuntimeException::class);

// 4. Static IPv6 coexists with a selection naming a 2.0 gateway or group and is told the selection owns the route.
$v6xml = '<freesense format="2.0"><interfaces>'
	.'<lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan>'
	.'<wan><enable/><if>em1</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet><upstream4>198.51.100.254</upstream4><ipaddrv6>fd12:2::8</ipaddrv6><subnetv6>64</subnetv6><upstream6>fd12:2::1</upstream6></wan>'
	.'</interfaces><routing6><enable/></routing6><static_routing><gateway><id>'.str_repeat('c',32)
		.'</id><name>V6_GW</name><role>lan</role><address>2001:db8:1::fe</address><enabled>1</enabled></gateway></static_routing></freesense>';
wire(StaticIpv6::fromDocument(ConfigurationDocument::parse($v6xml))->defaultSelected === false,'Automatic leaves the IPv6 default to static IPv6.');
wire(StaticIpv6::fromDocument(ConfigurationDocument::parse(str_replace('</freesense>',
	'<gateways><defaultgw6>V6_GW</defaultgw6></gateways></freesense>',$v6xml)))->defaultSelected === true,
	'A selected IPv6 default gateway coexists with static IPv6.');
wireThrows(fn() => StaticIpv6::fromDocument(ConfigurationDocument::parse(
	str_replace('</freesense>','<gateways><defaultgw6>WAN_DYNAMIC</defaultgw6></gateways></freesense>',$v6xml))));

$directory = realpath(sys_get_temp_dir()).'/fs-defaultgw-'.bin2hex(random_bytes(8));
mkdir($directory,0700);
try {
	$store = new ConfigurationStore($directory);
	(new StaticRouteReceipt($directory))->save(['boot'=>'1.0','active'=>$confirmed,'previous'=>null,'owned'=>[],'pending'=>null]);
	$calls = [];
	$exit = 0;
	$command = static function (array $argv) use (&$calls, &$default, &$exit): CommandOutput {
		$calls[] = $argv;
		if ($exit === 0 && ($argv[4] ?? null) === 'default') $default = ['gateway'=>explode('%',$argv[5])[0],'interface'=>$argv[7]];
		return new CommandOutput($exit,'');
	};
	$decision = [$group=>['members'=>[$gw],'paths'=>$paths]];
	$route = new DefaultGatewayRoute($store,$command,$facts,static function () use (&$decision): array { return ['groups'=>$decision]; });
	$ownedFile = "$directory/default-gateway-route.json";

	// 5. Switching, verifying, failing over and handing back to Automatic.
	$default = ['gateway'=>'198.51.100.254','interface'=>'em1'];
	wire($route->reconcile($doc,time()) === [4=>'changed',6=>'automatic']
		&& $calls === [['/sbin/route','-n','change','-inet','default','203.0.113.254','-ifp','em2']],
		'The group moves the default route to tier one.');
	wire(is_file($ownedFile) && json_decode(PrivateFile::read($ownedFile,4096),true) === ['4'=>['gateway'=>'203.0.113.254','device'=>'em2']],'The installed route is recorded.');
	$calls = [];
	wire($route->reconcile($doc,time())[4] === 'unchanged' && $calls === [],'A matching route is left alone.');
	$decision = [$group=>['members'=>['wan4'],'paths'=>$paths]];
	wire($route->reconcile($doc,time())[4] === 'changed' && $default === ['gateway'=>'198.51.100.254','interface'=>'em1'],'Failover to tier two.');
	$decision = [$group=>['members'=>[],'paths'=>[]]];
	$calls = [];
	wire($route->reconcile($doc,time())[4] === 'unavailable' && $calls === [],'With every member down the route is kept.');
	$decision = [$group=>['members'=>[$gw],'paths'=>$paths]];
	$exit = 1;
	wire($route->reconcile($doc,time())[4] === 'failed' && $default['interface'] === 'em1','A refused change is reported, never assumed.');
	$exit = 0;
	wire($route->reconcile($doc,time())[4] === 'changed' && $default['interface'] === 'em2','The next reconcile retries.');
	$calls = [];
	wire($route->reconcile($dhcp,time())[4] === 'unavailable' && is_file($ownedFile) && $calls === [],
		'Automatic waits for the DHCP WAN lease before handing back an owned route.');
	StaticRouting::saveDefaults($doc,$revision(),['defaultgw4'=>'']);
	$calls = [];
	wire($route->reconcile($doc,time())[4] === 'restored' && $calls === [
		['/sbin/route','-n','change','-inet','default','198.51.100.254','-ifp','em1']] && !is_file($ownedFile),
		'Automatic restores the WAN default once.');
	$calls = [];
	wire($route->reconcile($doc,time())[4] === 'automatic' && $calls === [],'Automatic leaves the route to its owner afterwards.');
	// A gateway that is not on its link is refused before any command.
	StaticRouting::saveDefaults($doc,$revision(),['defaultgw4'=>'OPT_GW']);
	$offLink = $connected;
	$facts->routeResolver = static fn(string $family): array => $family === 'inet'
		? [$offLink[0], ['destination'=>'0.0.0.0','prefix'=>0,'gateway'=>'198.51.100.254','flags'=>['U','G'],'interface'=>'em1']] : [];
	$calls = [];
	wire($route->reconcile($doc,time())[4] === 'failed' && $calls === [],'An off-link gateway is refused.');

	// 6. Gateway monitor inputs: global and per-gateway state killing, the global monitor route switch, the default check of built-ins.
	$monitor = new GatewayMonitor($store,$directory);
	$targets = $monitor->targets($doc);
	wire($targets['wan4']['verify_default'] === false && $targets[$gw]['verify_default'] === false && $targets[$gw]['kill_states'] === 'none',
		'Selected: built-ins are checked on-link; killing defaults to none.');
	StaticRouting::saveDefaults($doc,$revision(),['defaultgw4'=>'']);
	wire($monitor->targets($doc)['wan4']['verify_default'] === true,'Automatic: the built-in WAN gateway must be the system default.');
	$system = $doc->getElementsByTagName('system')->item(0);
	$system->appendChild($doc->createElement('gw_down_kill_states','all'));
	$system->appendChild($doc->createElement('dpinger_dont_add_static_routes'));
	StaticRouting::saveGateway($doc,$revision(),$gw,['name'=>'OPT_GW','role'=>'opt1','address'=>'203.0.113.254','enabled'=>true,'monitor'=>'192.0.2.200']);
	$confirm = static function () use ($doc, $directory): void {
		$definitions = StaticRouting::definitions($doc);
		$active = ['definitions'=>$definitions,'routes'=>[],'gateways'=>array_diff_key(StaticRouting::gatewayBindings($doc,$definitions),['wan4'=>true])];
		(new StaticRouteReceipt($directory))->save(['boot'=>'1.0','active'=>$active,'previous'=>null,'owned'=>[],'pending'=>null]);
	};
	$confirm();
	wire(MiscSettings::gatewayMonitoring($doc) === ['gw_down_kill_states'=>'all','dpinger_dont_add_static_routes'=>true],'The Misc owner exposes the global values.');
	wire(!isset(MiscSettings::DEFERRED['gw_down_kill_states']) && !isset(MiscSettings::DEFERRED['dpinger_dont_add_static_routes']),
		'The two settings are no longer marked as stored only.');
	$targets = $monitor->targets($doc);
	wire($targets[$gw]['host_route'] === false && $targets[$gw]['kill_states'] === 'all' && $targets['wan4']['kill_states'] === 'all','The global options reach the monitor.');
	$system->removeChild($system->getElementsByTagName('dpinger_dont_add_static_routes')->item(0));
	StaticRouting::saveGateway($doc,$revision(),$gw,['name'=>'OPT_GW','role'=>'opt1','address'=>'203.0.113.254','enabled'=>true,
		'monitor'=>'192.0.2.200','gw_down_kill_states'=>'down']);
	$confirm();
	$targets = $monitor->targets($doc);
	wire($targets[$gw]['host_route'] === true && $targets[$gw]['kill_states'] === 'down','The per-gateway choice wins over the global one.');
	wire(!array_key_exists('kill_states',$monitor->status($doc)['gateways'][0])
		&& !array_key_exists('verify_default',$monitor->status($doc)['gateways'][0]),'Status rows keep their shape.');

	// 7. State killing: pure plan, edge-triggered native kills through fixed argument vectors.
	wire(GatewayDownStates::mode('','down') === 'down' && GatewayDownStates::mode('none','all') === 'none' && GatewayDownStates::mode('down','none') === 'down','Mode resolution.');
	$row = static fn(string $gateway, string $mode, array $extra = []): array => $extra
		+ ['gateway'=>$gateway,'kill_states'=>$mode,'disabled'=>false,'action_disable'=>false,'force_down'=>false];
	$t = ['a'=>$row('203.0.113.254','down'),'b'=>$row('203.0.113.250','none'),'c'=>$row('203.0.113.251','down',['action_disable'=>true]),
		'd'=>$row('203.0.113.252','down',['force_down'=>true]),'e'=>$row('203.0.113.253','down',['disabled'=>true])];
	$downAll = array_fill_keys(array_keys($t),['health'=>'high_loss']);
	wire(GatewayDownStates::plan($t,$downAll,[]) === ['flush'=>false,'kill'=>['203.0.113.254'],'handled'=>['a'=>true]],'Only an eligible gateway with killing on is killed.');
	wire(GatewayDownStates::plan($t,['a'=>['health'=>'unavailable']],[])['kill'] === []
		&& GatewayDownStates::plan($t,['a'=>['health'=>'high_latency']],[])['kill'] === ['203.0.113.254'],'Only a measured down counts.');
	wire(GatewayDownStates::plan(['f'=>$row('198.51.100.254','all'),'a'=>$t['a']],['f'=>['health'=>'high_loss'],'a'=>['health'=>'high_loss']],
		[]) === ['flush'=>true,'kill'=>[],'handled'=>['f'=>true,'a'=>true]],'Flush all replaces the per-gateway kills.');
	$pf = [];
	$pfExit = 0;
	$pfctl = new Pfctl(static function (array $argv, int $max) use (&$pf, &$pfExit): CommandOutput { $pf[] = $argv; return new CommandOutput($pfExit,''); });
	$states = new GatewayDownStates($pfctl);
	wire($states->observe($t,$downAll) === ['flush'=>false,'kill'=>['203.0.113.254']]
		&& $pf === [['/sbin/pfctl','-M','-k','gateway','-k','203.0.113.254']],'The pinned state kill command.');
	$pf = [];
	wire($states->observe($t,$downAll) === ['flush'=>false,'kill'=>[]] && $pf === [],'No repeat while the gateway stays down.');
	$states->observe($t,['a'=>['health'=>'healthy']]);
	wire($states->observe($t,$downAll)['kill'] === ['203.0.113.254'],'A new failure after recovery kills again.');
	$retry = new GatewayDownStates($pfctl);
	$pfExit = 1;
	wire($retry->observe($t,$downAll)['kill'] === [],'A refused kill is not reported.');
	$pfExit = 0;
	wire($retry->observe($t,$downAll)['kill'] === ['203.0.113.254'],'A refused kill is retried.');
	$pf = [];
	(new GatewayDownStates($pfctl))->observe(['f'=>$row('198.51.100.254','all')],['f'=>['health'=>'high_loss']]);
	wire($pf === [['/sbin/pfctl','-F','states']],'Flush all states.');
	wireThrows(fn() => $pfctl->killGatewayStates('203.0.113.254; reboot'));
	wireThrows(fn() => $pfctl->killGatewayStates('fe80::1%em0'));

	// 8. The worker follows the monitor: a measured down of a gateway with killing on reaches pfctl, the selection reaches the route.
	$active = ['definitions'=>StaticRouting::definitions($doc),'routes'=>[],
		'gateways'=>array_diff_key(StaticRouting::gatewayBindings($doc,StaticRouting::definitions($doc)),['wan4'=>true])];
	(new StaticRouteReceipt($directory))->save(['boot'=>'1.0','active'=>$active,'previous'=>null,'owned'=>[],'pending'=>null]);
	PrivateFile::replace("$directory/sample.json",json_encode(['at'=>time(),
		'entries'=>[$gw=>['key'=>GatewayMonitor::identity($active['gateways'][$gw]),'source'=>'203.0.113.1','metrics'=>[1000,100,50]]]]));
	$pf = [];
	$facts->routeResolver = static function (string $family) use (&$default, $connected): ?array {
		return $family !== 'inet' ? [] : [...$connected, ['destination'=>'0.0.0.0','prefix'=>0,'gateway'=>$default['gateway'],'flags'=>['U','G','S'],'interface'=>$default['interface']]];
	};
	$default = ['gateway'=>'198.51.100.254','interface'=>'em1'];
	StaticRouting::saveDefaults($doc,$revision(),['defaultgw4'=>'OPT_GW']);
	$worker = new GatewayMonitorWorker($store,$directory,'/nonexistent/dpinger',new DefaultGatewayRoute($store,$command,$facts),new GatewayDownStates($pfctl));
	$result = $worker->followHealth($doc,time());
	wire($result['default_route'][4] === 'changed' && $default['interface'] === 'em2','The worker points the default route at the selected gateway.');
	wire($result['states'] === ['flush'=>false,'kill'=>['203.0.113.254']] && $pf === [['/sbin/pfctl','-M','-k','gateway','-k','203.0.113.254']],
		'The worker kills the states of the down gateway.');
} finally {
	foreach (glob($directory.'/{,.}*',GLOB_BRACE) ?: [] as $file) if (is_file($file)) unlink($file);
	rmdir($directory);
}
echo "Default gateway route, coexistence with the WAN and static IPv6 owners, group guards, monitor options and state killing passed.\n";
