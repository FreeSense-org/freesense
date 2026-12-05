<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Services > DHCP Server on several interfaces (pinned services_dhcp.php): one Kea instance, one subnet each, never the WAN. */

use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Dhcp\LeasePage;
use FreeSense\Dhcp\Scope;
use FreeSense\Dhcp\ScopeSettings;
use FreeSense\Dhcp\ServerConfig;
use FreeSense\Dhcp\ServerInterfaces;
use FreeSense\Dhcp\StaticMappings;
use FreeSense\Firewall\Automatic\DefaultRuleLogging;
use FreeSense\Firewall\Automatic\HostDefaults;
use FreeSense\Http\Dhcp\DhcpServerForm;
use FreeSense\Http\Dhcp\DhcpServerPage;
use FreeSense\Http\Dhcp\StaticMappingForm;
use FreeSense\Http\FormError;
use FreeSense\Http\ManagementRoute;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

function scopesCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}
$refused = static function (Closure $operation): void {
	try {
		$operation();
	} catch (InvalidArgumentException | FormError) {
		return;
	}
	throw new RuntimeException('An unserved interface or conflicting scope was accepted.');
};

$interfaces = '<interfaces><wan><enable/><if>em0</if><ipaddr>203.0.113.2</ipaddr><subnet>24</subnet><upstream4>203.0.113.1</upstream4></wan>'
	. '<lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<opt1><enable/><if>em1.10</if><descr>GUEST</descr><ipaddr>198.51.100.1</ipaddr><subnet>25</subnet></opt1>'
	. '<opt2><enable/><if>em2</if><ipaddr>198.51.100.130</ipaddr><subnet>25</subnet><upstream4>198.51.100.129</upstream4></opt2>'
	. '<opt3><enable/><if>em3</if><ipaddr>dhcp</ipaddr></opt3><opt4><if>em4</if><ipaddr>192.0.2.129</ipaddr><subnet>25</subnet></opt4></interfaces>';
$parse = static fn(string $dhcpd = '', ?string $links = null): DOMDocument =>
	ConfigurationDocument::parse('<freesense format="2.0">' . ($links ?? $interfaces) . $dhcpd . '</freesense>');
$scope = static fn(string $role, string $from, string $to, string $more = ''): string =>
	"<$role><enable/><range><from>$from</from><to>$to</to></range>$more</$role>";

// Only enabled internal interfaces with a static IPv4 subnet are offered, VLANs included.
$doc = $parse();
scopesCheck(array_keys(ServerInterfaces::offered($doc)) === ['lan', 'opt1'], 'Offered: ' . implode(',', array_keys(ServerInterfaces::offered($doc))));
scopesCheck(Scope::id('lan') === 1 && Scope::id('opt1') === 2 && Scope::id('opt12') === 13, 'Subnet IDs follow the interface.');
$refused(fn() => ServerConfig::fromSaved($parse('<dhcpd><wan><enable/></wan></dhcpd>')));
foreach (['wan', 'opt2', 'opt3', 'opt4'] as $role) {
	scopesCheck(ServerConfig::fromSaved($parse('<dhcpd>' . ($role === 'wan' ? '' : $scope($role, '192.0.2.10', '192.0.2.20')) . '</dhcpd>')) === null,
		"A server on $role must not run.");
	$refused(function () use ($parse, $role): void {
		$draft = $parse();
		ScopeSettings::replace($draft, $role, ['revision' => ScopeSettings::draft($draft, $role)['revision'], 'enabled' => true]);
	});
}

// Two scopes, each with its own pool, options, lifetimes and mappings, in one server.
$dhcpd = '<dhcpd>' . $scope('opt1', '198.51.100.20', '198.51.100.40', '<defaultleasetime>600</defaultleasetime>'
	. '<staticmap><id>' . str_repeat('b', 32) . '</id><mac>02:00:00:00:00:02</mac><address>198.51.100.5</address><description>Floor printer</description></staticmap>')
	. $scope('lan', '192.0.2.10', '192.0.2.20', '<dnsserver>192.0.2.53</dnsserver>') . '</dhcpd>';
$resolver = '<unbound><enable/><active_interface>opt1</active_interface></unbound>';
$config = ServerConfig::fromSaved($parse($dhcpd . $resolver));
$kea = json_decode($config->render('/var/db/freesense-dhcp4/leases.csv'), true, flags: JSON_THROW_ON_ERROR)['Dhcp4'];
scopesCheck($kea['interfaces-config']['interfaces'] === ['em1', 'em1.10'] && array_column($kea['subnet4'], 'id') === [1, 2]
	&& array_column($kea['subnet4'], 'interface') === ['em1', 'em1.10'] && array_column($kea['subnet4'], 'subnet') === ['192.0.2.0/24', '198.51.100.0/25']
	&& array_column($kea['subnet4'], 'valid-lifetime') === [7200, 600], 'Two subnets in one instance.');
$options = static fn(int $at): array => array_column($kea['subnet4'][$at]['option-data'], 'data', 'name');
scopesCheck($options(0) === ['routers' => '192.0.2.1', 'domain-name-servers' => '192.0.2.53']
	&& $options(1) === ['routers' => '198.51.100.1', 'domain-name-servers' => '198.51.100.1'], 'Each interface hands out its own router and DNS.');
scopesCheck(!isset($kea['subnet4'][0]['reservations']) && $kea['subnet4'][1]['reservations'][0]['ip-address'] === '198.51.100.5'
	&& $kea['host-reservation-identifiers'] === ['hw-address', 'client-id'], 'Mappings stay on their interface.');
scopesCheck($kea['subnet4'][1]['reservations'][0]['user-context'] === ['description' => 'Floor printer'], 'The description of a mapping travels with its reservation to the lease page.');
scopesCheck($config->listeners() === [['interface' => 'lan', 'device' => 'em1', 'address' => '192.0.2.1', 'id' => 1],
	['interface' => 'opt1', 'device' => 'em1.10', 'address' => '198.51.100.1', 'id' => 2]], 'Listeners follow the scopes.');

// An interface that is not up waits; the others are served. With none up the start fails.
$lanUp = "em1: flags=8843<UP,BROADCAST,RUNNING> mtu 1500\n\tinet 192.0.2.1/24\n";
$partial = ServerConfig::fromDocument($parse($dhcpd), IfconfigFixture::snapshot($lanUp));
scopesCheck($partial->waiting === ['GUEST'] && array_column($partial->listeners(), 'interface') === ['lan'], 'A missing VLAN must not stop the LAN.');
$refused(fn() => ServerConfig::fromDocument($parse($dhcpd), IfconfigFixture::snapshot('')));

// Overlapping subnets are refused; a pool is checked against its own interface, named when more than one is enabled.
$overlap = str_replace('<ipaddr>198.51.100.1</ipaddr><subnet>25</subnet>', '<ipaddr>192.0.2.200</ipaddr><subnet>24</subnet>', $interfaces);
$refused(fn() => ServerConfig::fromSaved($parse('<dhcpd>' . $scope('lan', '192.0.2.10', '192.0.2.20') . $scope('opt1', '192.0.2.30', '192.0.2.40') . '</dhcpd>', $overlap)));
try {
	ServerConfig::fromSaved($parse('<dhcpd>' . $scope('lan', '192.0.2.10', '192.0.2.20') . $scope('opt1', '192.0.2.30', '192.0.2.40') . '</dhcpd>'));
	throw new RuntimeException('A foreign pool was accepted.');
} catch (InvalidField $error) {
	scopesCheck(str_starts_with($error->getMessage(), 'GUEST: '), $error->getMessage());
}

// Saving one interface leaves the other byte for byte; disabling keeps its settings; mappings belong to their tab.
$doc = $parse($dhcpd);
$lanXml = static fn(DOMDocument $d): string => $d->saveXML((new DOMXPath($d))->query('/freesense/dhcpd/lan')->item(0));
$before = $lanXml($doc);
$draft = ScopeSettings::draft($doc, 'opt1');
ScopeSettings::replace($doc, 'opt1', ['revision' => $draft['revision'], 'enabled' => false]);
scopesCheck($lanXml($doc) === $before && !ScopeSettings::fromDocument($doc, 'opt1')->enabled
	&& count(ScopeSettings::fromDocument($doc, 'opt1')->reservations) === 1, 'Disabling touched another interface.');
$guest = StaticMappings::snapshot($doc, 'opt1');
StaticMappings::change($doc, 'opt1', $guest['revision'], null, ['mac' => '02:00:00:00:00:09', 'address' => '198.51.100.9']);
scopesCheck(count(StaticMappings::snapshot($doc, 'opt1')['mappings']) === 2 && StaticMappings::snapshot($doc, 'lan')['mappings'] === [], 'Mapping tab.');
$refused(fn() => StaticMappings::change($doc, 'lan', StaticMappings::snapshot($doc, 'lan')['revision'], null,
	['mac' => '02:00:00:00:00:0a', 'address' => '198.51.100.10']));

// The page names the tabs and carries the checks of the selected interface; the routes address one interface each.
$page = DhcpServerPage::read($parse($dhcpd), '/api/v1/services/dhcp/opt1')->packet()['body']['data'];
scopesCheck(array_column($page['interfaces'], 'interface') === ['lan', 'opt1'] && $page['label'] === 'GUEST' && $page['mappingCount'] === 1
	&& array_column($page['checks'], 'cidr', 'kind')['ipv4PoolOn'] === '198.51.100.1/25', 'Interface tabs and checks.');
scopesCheck(array_column(StaticMappingForm::checks($parse($dhcpd), 'opt1'), 'cidr', 'kind')['ipv4ReservationOn'] === '198.51.100.1/25', 'Mapping checks.');
$refused(fn() => DhcpServerPage::read($parse($dhcpd), '/api/v1/services/dhcp/opt2'));
scopesCheck((new DhcpServerForm())->schema($parse($dhcpd))['fields']['interface']['choices'] === ['lan', 'opt1'], 'The command offers served interfaces only.');
scopesCheck(ManagementRoute::resolve('/api/v1/services/dhcp/opt1') === ManagementRoute::DhcpServer
	&& ManagementRoute::resolve('/services/dhcp/opt1/mappings/edit') === ManagementRoute::Shell
	&& ManagementRoute::resolve('/api/v1/services/dhcp/opt1/mappings') === ManagementRoute::DhcpMappings
	&& ManagementRoute::resolve('/api/v1/services/dhcp/wan') === null, 'Per interface routes.');

// Leases carry the interface of their subnet.
$subnets = [['id' => 1, 'subnet' => '192.0.2.0/24', 'role' => 'lan'], ['id' => 2, 'subnet' => '198.51.100.0/25', 'role' => 'opt1']];
$row = ['ip-address' => '192.0.2.10', 'hw-address' => '02:00:00:00:00:01', 'subnet-id' => 1, 'valid-lft' => 30, 'cltt' => 100, 'state' => 0];
$leases = LeasePage::read(['result' => 0, 'arguments' => ['leases' => [$row, ['ip-address' => '198.51.100.20', 'subnet-id' => 2] + $row]]],
	$subnets, null, 10, 110)['leases'];
scopesCheck(array_column($leases, 'interface') === ['lan', 'opt1'], 'Lease interfaces.');

// The automatic "allow access to DHCP server" rules follow exactly the enabled servers.
$rules = HostDefaults::fromDocument($parse($dhcpd))->blocks(new DefaultRuleLogging());
foreach (['em1' => '192.0.2.1', 'em1.10' => '198.51.100.1'] as $device => $address) {
	foreach (["pass in quick on $device inet proto udp from any port = 68 to 255.255.255.255 port = 67 label \"fs:dhcp\"",
		"pass in quick on $device inet proto udp from any port = 68 to $address port = 67 label \"fs:dhcp\"",
		"pass out quick on $device inet proto udp from $address port = 67 to any port = 68 label \"fs:dhcp\""] as $line) {
		scopesCheck(str_contains($rules, "$line\n"), "Missing: $line");
	}
}
scopesCheck(substr_count($rules, 'fs:dhcp"') === 6 && !str_contains($rules, 'on em0 inet proto udp'), 'No DHCP server rule on the WAN.');
scopesCheck(!str_contains(HostDefaults::fromDocument($parse())->blocks(new DefaultRuleLogging()), 'fs:dhcp'), 'No server, no rule.');

// 1.2 import: every served interface keeps its server; a server 2.0 cannot run is listed and stays off.
$full = (string)file_get_contents(__DIR__ . '/fixtures/legacy-1.2/firewall-config.xml');
$source = (string)preg_replace('~<dhcpd>.*</dhcpd>~s', '<dhcpd><lan><enable/><range><from>192.168.1.100</from><to>192.168.1.199</to></range></lan>'
	. '<opt1><enable/><range><from>192.168.20.100</from><to>192.168.20.120</to></range><staticmap><mac>00:11:22:33:44:66</mac>'
	. '<ipaddr>192.168.20.50</ipaddr></staticmap></opt1><wan><enable/><range><from>192.0.2.10</from><to>192.0.2.20</to></range></wan></dhcpd>', $full);
$guest = (string)preg_match('~<opt1>.*?<ipaddr>([0-9.]+)</ipaddr>~s', $full, $match);
$source = str_replace(['192.168.20.100', '192.168.20.120', '192.168.20.50'], array_map(
	static fn(int $host): string => implode('.', array_slice(explode('.', $match[1]), 0, 3)) . ".$host", [100, 120, 50]), $source);
$result = ConfigurationImporter12::analyse($source);
$imported = ConfigurationDocument::parse($result['xml']);
$all = ScopeSettings::all($imported);
scopesCheck(array_keys($all) === ['lan', 'opt1'] && $all['opt1']->enabled && count($all['opt1']->reservations) === 1,
	'Imported scopes: ' . implode(',', array_keys($all)) . ' ' . implode(' | ', $result['report']['unsupported']));
scopesCheck(count(ServerConfig::fromSaved($imported)->scopes) === 2, 'Both imported servers run.');
scopesCheck(!str_contains($result['xml'], '<wan><enable/><range>'), 'The WAN server is never imported.');

// An interface change restarts the DHCP server and the resolver; one failure does not stop the other.
$ran = [];
$notes = (new \FreeSense\Network\Interfaces\InterfaceServices(static function (array $argv) use (&$ran): \FreeSense\System\CommandOutput {
	$ran[] = implode(' ', $argv);
	return new \FreeSense\System\CommandOutput(count($ran) === 1 ? 1 : 0, '');
}))->apply();
scopesCheck($ran === array_map(static fn(string $name): string => "/usr/local/sbin/freesense-$name apply", ['dhcp4', 'resolver', 'dns-forwarder', 'upnp', 'igmpproxy', 'snmp'])
	&& count($notes) === 1, 'Services follow interfaces.');
// The tab strip never offers the WAN or another uplink.
$facts = new \FreeSense\Http\DocumentMenuFacts($parse());
$tabs = \FreeSense\Http\NavigationDefinition::standard()->navigation(['dhcp' => true, 'dhcpSettings' => true], $facts, [])['tabs']['services-dhcp-interfaces']['items'];
scopesCheck(array_column($tabs, 'path') === ['/services/dhcp/settings', '/services/dhcp/lan', '/services/dhcp/opt1'], json_encode($tabs));

echo "DHCP server interfaces, scopes, mappings, leases, firewall rules, routes and 1.2 import passed.\n";
