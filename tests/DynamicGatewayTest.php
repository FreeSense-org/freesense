<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Gateways\GatewayGroupActivation;
use FreeSense\Firewall\GatewayRuleRoutes;
use FreeSense\Firewall\IndividualGatewayRoutes;
use FreeSense\Firewall\RuleFamily;
use FreeSense\Network\Gateways\GatewayMonitor;
use FreeSense\Network\Gateways\GatewaySource;
use FreeSense\System\CommandOutput;
use FreeSense\Network\Gateways\GatewayGroupGeneration;
use FreeSense\Network\Gateways\GatewayGroups;
use FreeSense\Network\Interfaces\WanLease;
use FreeSense\Network\Routing\RoutingLinks;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\Firewall\Activation\StoredPolicy;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
require __DIR__ . '/FakeNetworkFacts.php';

function dynamicCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

$leases = sys_get_temp_dir() . '/fs-dyngw-' . bin2hex(random_bytes(6));
mkdir($leases, 0700);
putenv("FREESENSE_DHCP_LEASE_DIR=$leases");
$lease = static function (string $address, string $router) use ($leases): void {
	$file = "$leases/dhclient.leases.em0";
	file_put_contents($file, "lease {\n  interface \"em0\";\n  fixed-address $address;\n  option subnet-mask 255.255.255.0;\n"
		. "  option routers $router;\n  expire 4 2099/01/01 00:00:00;\n}\n");
	chmod($file, 0644);
};
try {
	// A Development 1.2 dual WAN: DHCP WAN (saved dynamic gateway with monitor settings) and a static second uplink.
	$full = (string)file_get_contents(__DIR__ . '/fixtures/legacy-1.2/firewall-config.xml');
	$source = str_replace([
		"<ipaddr>198.51.100.2</ipaddr>\n\t\t\t<subnet>24</subnet>\n\t\t\t<gateway>WANGW</gateway>",
		"<ipaddr>192.168.2.1</ipaddr>\n\t\t\t<subnet>24</subnet>",
		"<gateway_item>\n\t\t\t<interface>wan</interface>\n\t\t\t<gateway>198.51.100.1</gateway>\n\t\t\t<name>WANGW</name>\n\t\t\t<ipprotocol>inet</ipprotocol>\n\t\t</gateway_item>",
		'<defaultgw4>WANGW</defaultgw4>', '<aliases>', '<tracker>0100000101</tracker>',
	], [
		'<ipaddr>dhcp</ipaddr>',
		"<ipaddr>203.0.113.2</ipaddr>\n\t\t\t<subnet>24</subnet>",
		'<gateway_item><interface>wan</interface><gateway>dynamic</gateway><name>WAN_DHCP</name><ipprotocol>inet</ipprotocol><monitor>192.0.2.53</monitor><weight>2</weight></gateway_item>'
		. '<gateway_item><interface>opt1</interface><gateway>203.0.113.1</gateway><name>SECONDGW</name><ipprotocol>inet</ipprotocol></gateway_item>',
		'<gateway_group><name>Failover</name><item>WAN_DHCP|1|address</item><item>SECONDGW|2|address</item><trigger>down</trigger></gateway_group><defaultgw4>WAN_DHCP</defaultgw4>',
		'<staticroutes><route><network>10.20.0.0/16</network><gateway>WAN_DHCP</gateway></route></staticroutes><aliases>',
		'<gateway>Failover</gateway>',
	], $full);
	dynamicCheck(substr_count($source, 'WAN_DHCP') === 4, 'The fixture was not changed as expected.');
	// Port forwards and 1:1 mappings on a DHCP WAN are a separate limit of the importer.
	$source = (string)preg_replace('~<nat>.*</nat>~s', '', $source);
	$result = ConfigurationImporter12::forAppliance($source);
	dynamicCheck($result['report']['unsupported'] === [], 'A DHCP multi-WAN converts: ' . implode(' | ', $result['report']['unsupported']));
	$doc = ConfigurationDocument::parse($result['xml']);
	$routes = StaticRouting::definitions($doc)['routes'];
	dynamicCheck(count($routes) === 1 && $routes[0]['gateway'] === 'wan4', 'The static route uses the WAN gateway.');
	$group = array_values(GatewayGroups::entries($doc))[0];
	dynamicCheck(array_column($group->members, 'gateway')[0] === 'wan4', 'The group uses the WAN gateway.');
	$rule = array_column(StoredPolicy::fromDocument($doc)['rules'], null, 'description')['Default allow LAN to any rule'];
	dynamicCheck(($rule['gateway_group'] ?? '') === $group->id, 'The policy rule keeps its group.');

	// Without a lease the gateway keeps its identity and settings; a route through it waits.
	$links = RoutingLinks::fromDocument($doc);
	$row = $links->defaults['wan4'];
	dynamicCheck($row['name'] === 'WAN_DHCP' && $row['monitor'] === '192.0.2.53' && $row['weight'] === 2 && $row['address'] === '0.0.0.0', 'Gateway row: ' . json_encode($row));
	dynamicCheck(StaticRouting::plan($doc)['routes'] === [], 'No route without a next hop.');
	$approval = GatewayGroupGeneration::candidate($doc, GatewayGroups::draft($doc)['revision']);

	$lease('198.51.100.40', '198.51.100.1');
	dynamicCheck(WanLease::current('em0') === ['address' => '198.51.100.40', 'prefix' => 24, 'gateway' => '198.51.100.1'], 'Lease reading.');
	$links = RoutingLinks::fromDocument($doc);
	dynamicCheck($links->gateway($links->defaults['wan4']) === ['gateway' => '198.51.100.1', 'role' => 'wan', 'device' => 'em0',
		'primary' => '198.51.100.40', 'prefix' => 24, 'dynamic' => true], 'The binding follows the lease.');
	$planned = array_values(StaticRouting::plan($doc)['routes']);
	dynamicCheck(count($planned) === 1 && $planned[0]['gateway'] === '198.51.100.1', 'The route follows the lease.');
	$first = GatewayGroupGeneration::candidate($doc, GatewayGroups::draft($doc)['revision']);
	$lease('198.51.100.77', '198.51.100.9');
	$moved = $first->rebound(RoutingLinks::fromDocument($doc));
	dynamicCheck($moved->gateways['wan4']['link']['gateway'] === '198.51.100.9' && $moved->digest === $first->digest && $first->digest === $approval->digest,
		'A new lease keeps the approval and moves the next hop.');
	dynamicCheck(GatewayGroupGeneration::fromInput($moved->input())->digest === $moved->digest, 'A stored approval reads back.');
	dynamicCheck(WanLease::current('em0', now: 4102444800 + 86400) === null, 'An expired lease gives no gateway.');

	// 1.2 automatic names of unsaved dynamic gateways (`<INTERFACE DESCRIPTION>_<TYPE>`) resolve too.
	$automatic = ConfigurationImporter12::analyse(str_replace('<gateway_item><interface>wan</interface><gateway>dynamic</gateway><name>WAN_DHCP</name><ipprotocol>inet</ipprotocol><monitor>192.0.2.53</monitor><weight>2</weight></gateway_item>', '', $source));
	dynamicCheck($automatic['report']['unsupported'] === [], 'Automatic name: ' . implode(' | ', $automatic['report']['unsupported']));

	// An approved group follows the lease without a new approval, and has no member while there is none.
	$lease('198.51.100.40', '198.51.100.1');
	$state = sys_get_temp_dir() . '/fs-dyngw-store-' . bin2hex(random_bytes(6));
	mkdir($state, 0700);
	$store = new ConfigurationStore($state);
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em1</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan>'
		. '<wan><enable/><if>em0</if><ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4></wan></interfaces><gateways><gateway_item><interface>wan</interface>'
		. '<gateway>dynamic</gateway><name>WAN_DHCP</name><ipprotocol>inet</ipprotocol><monitor_disable/></gateway_item></gateways></freesense>');
	$device = '198.51.100.40';
	$interfaces = IfconfigFixture::collector(static function () use (&$device): string {
		return "em0: flags=8943<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500\n\tinet $device/24\n";
	});
	$net = new FakeNetworkFacts();
	$net->routeResolver = static fn(): array => [['destination' => '198.51.100.0', 'prefix' => 24, 'gateway' => 'link#1', 'flags' => ['U'],
		'interface' => 'em0', 'mtu' => 0, 'weight' => 1, 'expire' => 0]];
	$source = new GatewaySource(static fn(array $args): CommandOutput => throw new LogicException('No command expected.'), $net);
	$service = new GatewayGroupActivation($store, $state, $interfaces, $source, static fn(): string => '1.0');
	$document = $store->document();
	$id = GatewayGroups::save($document, GatewayGroups::draft($document)['revision'], null, ['name' => 'OnlyWan', 'members' => [['gateway' => 'wan4', 'tier' => 1]]])['id'];
	$service->apply($document, GatewayGroups::draft($document)['revision'], $service->status($document)['revision']);
	$next = static fn(): ?string => $service->decisions($document, 1000)['groups'][$id]['paths']['wan4']['gateway'] ?? null;
	dynamicCheck($next() === '198.51.100.1', 'The approved group uses the lease router.');
	$device = '198.51.100.41';
	$lease($device, '198.51.100.7');
	dynamicCheck($next() === '198.51.100.7' && !$service->status($document)['pending'], 'The group follows a new lease.');
	unlink("$leases/dhclient.leases.em0");
	dynamicCheck($next() === null, 'No lease, no member.');

	// Monitored: until the monitor reports, firewall rules keep the member (the default route does not move to it);
	// once it reports an outage the rule loses it, and "skip rules when gateway is down" omits the rule.
	$lease('198.51.100.40', '198.51.100.1');
	$device = '198.51.100.40';
	$store->editDocument(static function (DOMDocument $doc): array {
		$doc->getElementsByTagName('monitor_disable')->item(0)->remove();
		return [];
	});
	$document = $store->document();
	$id = GatewayGroups::save($document, GatewayGroups::draft($document)['revision'], null, ['name' => 'Watched', 'trigger' => 'downloss', 'members' => [['gateway' => 'wan4', 'tier' => 1]]])['id'];
	$service->apply($document, GatewayGroups::draft($document)['revision'], $service->status($document)['revision']);
	$members = static fn(): array => $service->ruleSelection($document, 1000, [$id])['groups'][$id]['members'];
	dynamicCheck($members() === ['wan4'], 'Not yet reported: the rule keeps its gateway.');
	dynamicCheck($service->decisions($document, 1000)['groups'][$id]['members'] === [], 'Status and default route wait for a report.');
	$direct = IndividualGatewayRoutes::observe($store, $document, 1000, ['wan4'], new GatewayMonitor($store, $state), $interfaces, $source);
	dynamicCheck($direct->routeTo('wan4', RuleFamily::Ipv4, 'fallback') === ' route-to (em0 198.51.100.1)', 'Individual gateway before the first report.');
	$link = RoutingLinks::fromDocument($document)->gateway(RoutingLinks::fromDocument($document)->defaults['wan4']);
	file_put_contents("$state/sample.json", json_encode(['at' => 1000, 'entries' => ['wan4' => ['key' => GatewayMonitor::identity($link),
		'source' => '198.51.100.40', 'metrics' => [0, 0, 100], 'pending' => false]]]));
	chmod("$state/sample.json", 0600);
	dynamicCheck($members() === [], 'A reported outage removes the member.');
	$direct = IndividualGatewayRoutes::observe($store, $document, 1000, ['wan4'], new GatewayMonitor($store, $state), $interfaces, $source);
	dynamicCheck($direct->routeTo('wan4', RuleFamily::Ipv4, 'fallback') === '' && $direct->routeTo('wan4', RuleFamily::Ipv4, 'skip') === null,
		'Down: the default route only without "skip".');
	$rules = GatewayRuleRoutes::fromSelection($service->ruleSelection($document, 1000, [$id])['approval'],
		$service->ruleSelection($document, 1000, [$id])['groups']);
	dynamicCheck($rules->routeTo($id, RuleFamily::Ipv4, 'fallback') === '' && $rules->withSkipDown(true)->routeTo($id, RuleFamily::Ipv4, 'fallback') === null,
		'The global setting omits the rule of a down gateway.');
	dynamicCheck(GatewayRuleRoutes::fromInput($rules->withSkipDown(true)->input())->skipDown, 'The reviewed setting reads back.');
	// No lease at all: nothing to route to, as 1.2 treats a gateway without an address.
	unlink("$leases/dhclient.leases.em0");
	$direct = IndividualGatewayRoutes::observe($store, $document, 1000, ['wan4'], new GatewayMonitor($store, $state), $interfaces, $source);
	dynamicCheck($direct->routeTo('wan4', RuleFamily::Ipv4, 'skip') === null, 'A gateway without an address under "skip".');
	array_map(unlink(...), glob("$state/*") ?: []);
	rmdir($state);
} finally {
	array_map(unlink(...), glob("$leases/*") ?: []);
	rmdir($leases);
}
echo "Dynamic gateways keep their identity without a next hop, follow the lease and convert from a 1.2 multi-WAN.\n";
