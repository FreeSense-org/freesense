<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Http\Routing\StaticRoutingForm;
use FreeSense\Network\Gateways\DefaultGatewaySelection;
use FreeSense\Network\Gateways\GatewayMonitor;
use FreeSense\Network\Gateways\GatewayMonitorRoute;
use FreeSense\Network\Gateways\GatewayMonitorSettings;
use FreeSense\Network\Routing\StaticRouteReceipt;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
function check(bool $ok, string $reason): void { if (!$ok) throw new RuntimeException($reason); }
function refused(callable $call, string $field): void {
	try { $call(); } catch (InvalidField $e) { check($e->field === $field, "Refused {$e->field} instead of $field: {$e->getMessage()}"); return; }
	throw new RuntimeException("Expected a refusal on $field");
}

$doc = ConfigurationDocument::parse('<freesense format="2.0"><interfaces>'
	.'<lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	.'<wan><enable/><if>em1</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet><upstream4>198.51.100.254</upstream4></wan>'
	.'</interfaces><system><hostname>fixture</hostname></system></freesense>');
$revision = static fn(): string => StaticRouting::draft($doc)['revision'];
$base = ['name'=>'Probe_One','role'=>'lan','address'=>'192.0.2.2','enabled'=>true];
$save = static fn(array $fields, ?string $id = null): array => StaticRouting::saveGateway($doc,$revision(),$id,$fields);
$first = static fn(): array => StaticRouting::definitions($doc)['gateways'][0];

// Defaults are not stored; every other pinned option is stored under its pinned element name.
$id = $save($base + ['latencylow'=>200,'losshigh'=>20,'interval'=>500,'ipprotocol'=>'inet','monitor'=>'','gw_down_kill_states'=>'','force_down'=>false])['id'];
check(array_keys($first()) === ['id','name','role','address','enabled'],'A default value was stored.');
$full = $base + ['monitor'=>'192.0.2.99','action_disable'=>true,'force_down'=>true,'dpinger_dont_add_static_route'=>true,'gw_down_kill_states'=>'down',
	'latencylow'=>100,'latencyhigh'=>300,'losslow'=>5,'losshigh'=>15,'interval'=>250,'loss_interval'=>1000,'time_period'=>30000,'alert_interval'=>500,'data_payload'=>32,
	'weight'=>3,'description'=>'Monitored'];
$save($full,$id);
$row = $first();
check($row['monitor'] === '192.0.2.99' && $row['latencylow'] === 100 && $row['data_payload'] === 32 && $row['force_down'] === true
	&& $row['gw_down_kill_states'] === 'down' && $row['weight'] === 3,'A monitoring option was lost.');
$xml = $doc->saveXML();
foreach (['<monitor>192.0.2.99</monitor>','<action_disable>1</action_disable>','<dpinger_dont_add_static_route>1</dpinger_dont_add_static_route>',
	'<loss_interval>1000</loss_interval>','<time_period>30000</time_period>','<alert_interval>500</alert_interval>','<gw_down_kill_states>down</gw_down_kill_states>'] as $element) {
	check(str_contains($xml,$element),"Missing $element in the saved configuration.");
}
check(str_contains($xml,'<hostname>fixture</hostname>'),'Unrelated configuration changed.');
check(StaticRouting::normalize(StaticRouting::definitions($doc)) === StaticRouting::definitions($doc),'A saved row does not round-trip.');
$save($base + ['monitor'=>''],$id);
check(!isset($first()['monitor'],$first()['force_down'],$first()['latencylow']),'Resetting to defaults left values behind.');

// Validation: ranges, the pinned orderings, family and ownership of the monitor address.
foreach ([['latencylow'=>0],['latencyhigh'=>120001],['losshigh'=>101],['interval'=>0],['data_payload'=>65001]] as $bad) {
	refused(fn() => $save($base + $bad,$id), array_key_first($bad));
}
refused(fn() => $save($base + ['latencylow'=>500],$id),'latencyhigh');
refused(fn() => $save($base + ['losslow'=>20],$id),'losshigh');
refused(fn() => $save($base + ['interval'=>2000],$id),'loss_interval');
refused(fn() => $save($base + ['interval'=>600,'alert_interval'=>500],$id),'alert_interval');
refused(fn() => $save($base + ['time_period'=>3000],$id),'time_period');
refused(fn() => $save($base + ['monitor'=>'2001:db8::5'],$id),'monitor');
refused(fn() => $save($base + ['monitor'=>'224.0.0.1'],$id),'monitor');
refused(fn() => $save($base + ['monitor'=>'192.0.2.1'],$id),'monitor');
refused(fn() => $save($base + ['gw_down_kill_states'=>'all'],$id),'gw_down_kill_states');
refused(fn() => $save($base + ['force_down'=>'yes'],$id),'force_down');
refused(fn() => $save($base + ['ipprotocol'=>'inet6'],$id),'ipprotocol');
try { $save($base + ['unknown'=>1],$id); throw new RuntimeException('An unknown field was accepted.'); } catch (InvalidArgumentException) {}

// The shared descriptor carries the same ranges and the same pairwise checks to the browser.
$schema = StaticRoutingForm::EditGateway->schema();
foreach (GatewayMonitorSettings::LIMITS as $key=>[$min,$max]) {
	check($schema['fields'][$key]['min'] === $min && $schema['fields'][$key]['max'] === $max && $schema['fields'][$key]['required'] === false,"Descriptor range of $key differs.");
}
check(count($schema['checks']) === 4,'The descriptor lost a pairwise check.');
foreach ([TextFormat::RoutingMonitorHost] as $format) {
	foreach (['','192.0.2.9','2001:db8::9','fe80::9'] as $text) check($format->accepts($text),"Expected accepted '$text'.");
	foreach (['192.0.2.9/24','ff02::1','example.org','224.0.0.1'] as $text) check(!$format->accepts($text),"Expected rejected '$text'.");
}
$js = (string)file_get_contents(dirname(__DIR__).'/src/usr/local/www/assets/system/static-routing.js');
foreach (GatewayMonitorSettings::DEFAULTS as $key=>$default) {
	check(str_contains($js,"$key: $default"),"The editor default of $key differs from GatewayMonitorSettings::DEFAULTS.");
}

// Thresholds, forced state and the no-action option reach Status > Gateways and the group inputs.
$directory = realpath(sys_get_temp_dir()).'/fs-gwmon-'.bin2hex(random_bytes(8));
mkdir($directory,0700);
try {
	$store = new ConfigurationStore($directory);
	$monitor = new GatewayMonitor($store,$directory);
	$save($base + ['latencylow'=>50,'latencyhigh'=>60,'losslow'=>1,'losshigh'=>2,'monitor'=>'192.0.2.99'],$id);
	$definitions = StaticRouting::definitions($doc);
	$active = ['definitions'=>$definitions,'routes'=>[],'gateways'=>array_diff_key(StaticRouting::gatewayBindings($doc,$definitions),['wan4'=>true])];
	$receipt = new StaticRouteReceipt($directory);
	$record = ['boot'=>'123.0','active'=>$active,'previous'=>null,'owned'=>[],'pending'=>null];
	$receipt->save($record);
	$key = GatewayMonitor::identity($active['gateways'][$id]);
	$sample = static function (array $metrics) use ($directory,$id,$key): void {
		PrivateFile::replace("$directory/sample.json",json_encode(['at'=>time(),'entries'=>[$id=>['key'=>$key,'source'=>'192.0.2.1','metrics'=>$metrics]]]));
	};
	$state = static fn(): array => array_column($monitor->status($doc)['gateways'],null,'id')[$id];
	$health = static fn(): string => $monitor->groupInputs($doc,time())[$id]['health'];
	check($state()['monitor'] === '192.0.2.99','The custom monitor address is not reported.');
	foreach ([[[40000,100,0],'online','healthy'],[[55000,100,0],'degraded','warning'],[[70000,100,0],'down','high_latency'],
		[[1000,100,2],'degraded','warning'],[[1000,100,3],'down','high_loss']] as [$metrics,$expected,$expectedHealth]) {
		$sample($metrics);
		check($state()['state'] === $expected && $health() === $expectedHealth,"Custom thresholds were ignored for {$metrics[0]}/{$metrics[2]}.");
	}
	$save($base + ['latencylow'=>50,'latencyhigh'=>60,'losslow'=>1,'losshigh'=>2,'action_disable'=>true],$id);
	$record['active']['definitions'] = StaticRouting::definitions($doc);
	$receipt->save($record);
	$sample([70000,100,0]);
	check($state()['state'] === 'down' && $health() === 'warning','A no-action gateway can still be taken out of a group.');
	$save($base + ['force_down'=>true],$id);
	$record['active']['definitions'] = StaticRouting::definitions($doc);
	$receipt->save($record);
	$sample([1000,100,0]);
	check($state()['state'] === 'down' && $health() === 'forced_down','A forced gateway was reported as up.');
} finally {
	foreach (glob($directory.'/*') as $file) unlink($file);
	rmdir($directory);
}

// The probe: timing options as arguments, and a host route for a custom monitor, run only through fixed argument vectors.
check(GatewayMonitorSettings::probeArguments(GatewayMonitorSettings::DEFAULTS) === ['-s','500','-l','2000','-t','60000','-A','1000','-d','1'],'Default probe arguments changed.');
check(GatewayMonitorSettings::target(['address'=>'192.0.2.2','monitor'=>'192.0.2.9']) === '192.0.2.9','The monitor address is not the probe target.');
$calls = [];
$route = new GatewayMonitorRoute(function (array $argv) use (&$calls): CommandOutput { $calls[] = $argv; return new CommandOutput(0,''); });
$route->add('192.0.2.99','192.0.2.2','em0');
check($calls === [['/sbin/route','-n','delete','-inet','-host','192.0.2.99'],
	['/sbin/route','-n','add','-inet','-host','192.0.2.99','192.0.2.2','-ifp','em0']],'The monitor route commands changed.');
$calls = [];
$route->remove('2001:db8::9');
check($calls === [['/sbin/route','-n','delete','-inet6','-host','2001:db8::9']],'The IPv6 monitor route removal changed.');
foreach ([['192.0.2.2; id','em0'],['192.0.2.9','em0 -x']] as [$monitorText,$device]) {
	try { $route->add($monitorText,'192.0.2.2',$device); throw new RuntimeException('Unsafe route input was accepted.');
		} catch (RuntimeException $e) { check($e->getMessage() === 'Invalid gateway monitor route.','Unexpected refusal.'); }
}
$link = ['primary'=>'192.0.2.1','prefix'=>24];
check(GatewayMonitorRoute::onLink($link,'192.0.2.50') && !GatewayMonitorRoute::onLink($link,'203.0.113.5')
	&& GatewayMonitorRoute::onLink($link,'fe80::1'),'On-link detection changed.');
$failing = new GatewayMonitorRoute(static fn(array $argv): CommandOutput => new CommandOutput($argv[2] === 'add' ? 1 : 0,''));
try { $failing->add('192.0.2.99','192.0.2.2','em0'); throw new RuntimeException('A failed route was accepted.');
	} catch (RuntimeException $e) { check($e->getMessage() === 'Cannot add the gateway monitor route.','Unexpected route failure.'); }

// Default gateway selection: pinned element location, Automatic writes nothing, and a selected gateway is protected.
$save($base,$id);
check(DefaultGatewaySelection::choices($doc,StaticRouting::definitions($doc),4) === ['Probe_One']
	&& DefaultGatewaySelection::choices($doc,StaticRouting::definitions($doc),6) === [],'Default gateway choices are wrong.');
StaticRouting::saveDefaults($doc,$revision(),['defaultgw4'=>'Probe_One','defaultgw6'=>'']);
check(str_contains($doc->saveXML(),'<defaultgw4>Probe_One</defaultgw4>') && DefaultGatewaySelection::read($doc)['defaultgw4'] === 'Probe_One','The selection was not stored.');
refused(fn() => StaticRouting::saveDefaults($doc,$revision(),['defaultgw4'=>'Missing']),'defaultgw4');
refused(fn() => StaticRouting::saveDefaults($doc,$revision(),['defaultgw6'=>'Probe_One']),'defaultgw6');
refused(fn() => StaticRouting::removeGateway($doc,$revision(),$id),'id');
refused(fn() => $save(['enabled'=>false]+$base,$id),'enabled');
refused(fn() => $save(['name'=>'Renamed']+$base,$id),'name');
try { StaticRouting::saveDefaults($doc,str_repeat('0',64),[]); throw new RuntimeException('A stale revision was accepted.'); } catch (DomainException) {}
StaticRouting::saveDefaults($doc,$revision(),['defaultgw4'=>'','defaultgw6'=>'']);
check(!str_contains($doc->saveXML(),'defaultgw4') && !str_contains($doc->saveXML(),'<gateways'),'Automatic left an element behind.');
StaticRouting::removeGateway($doc,$revision(),$id);
echo "Gateway monitor options, thresholds, forced and no-action states, probe arguments, monitor route and default gateway selection passed.\n";
