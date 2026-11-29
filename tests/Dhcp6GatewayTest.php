<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Network\Gateways\DefaultGatewaySelection;
use FreeSense\Network\Dhcp6\Dhcp6ClientSettings;
use FreeSense\Network\Dhcp6\Dhcp6Lease;
use FreeSense\Network\Dhcp6\DhcpcdConfig;
use FreeSense\Network\Routing\RoutingLinks;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function d6Gw(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

// A DHCPv6 WAN and a SLAAC OPT1: the 1.2 dynamic gateways WAN_DHCP6 and OPT1_SLAAC appear once the client has seen a router.
$xml = '<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan>'
	. '<wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr><ipaddrv6>dhcp6</ipaddrv6></wan><opt1><enable/><if>em2</if><ipaddrv6>slaac</ipaddrv6></opt1>'
	. '</interfaces>%s</freesense>';
$doc = ConfigurationDocument::parse(sprintf($xml, ''));
$dir = sys_get_temp_dir() . '/fs-d6gw-' . getmypid();
try {
	$leases = new Dhcp6Lease($dir);
	d6Gw(array_keys(RoutingLinks::fromDocument($doc, $leases)->defaults) === ['wan4'], 'No router seen yet: only the DHCP IPv4 gateway of the WAN.');
	$leases->record(['reason' => 'BOUND6', 'interface' => 'em1', 'new_dhcp6_ia_na1_ia_addr1' => '2001:db8:ffff::100'], 1);
	$leases->record(['reason' => 'ROUTERADVERT', 'interface' => 'em1', 'nd1_from' => 'fe80::1'], 2);
	$leases->record(['reason' => 'ROUTERADVERT', 'interface' => 'em2', 'nd1_from' => 'fe80::2'], 3);
	$links = RoutingLinks::fromDocument($doc, $leases);
	d6Gw(array_keys($links->defaults) === ['wan4', 'wan6', 'opt16'], 'Gateways: ' . json_encode($links->defaults));
	d6Gw($links->defaults['wan6']['name'] === 'WAN_DHCP6' && $links->defaults['wan6']['address'] === 'fe80::1'
		&& $links->defaults['opt16']['name'] === 'OPT1_SLAAC', 'Pinned names and router addresses.');
	$binding = $links->gateway($links->defaults['wan6']);
	d6Gw($binding['gateway'] === 'fe80::1' && $binding['device'] === 'em1' && $binding['primary'] === '2001:db8:ffff::100' && $binding['prefix'] === 128
		&& $binding['dynamic'] === true, 'WAN binding: ' . json_encode($binding));
	d6Gw($links->gateway($links->defaults['opt16'])['primary'] === '::' && $links->gateway($links->defaults['opt16'])['prefix'] === 64, 'SLAAC binding without a DHCPv6 address.');

	// Default route ownership: only the default gateway routes (1.2). Automatic: the WAN; a chosen dynamic gateway: that one.
	$clients = Dhcp6ClientSettings::fromDocument($doc);
	$auto = new DhcpcdConfig($clients);
	d6Gw($auto->routes($clients[0]) && !$auto->routes($clients[1]) && substr_count($auto->render(), "\tnogateway\n") === 1
		&& str_contains($auto->render(), "interface em2\n\tipv6rs\n\tinform6\n\toption dhcp6_name_servers, dhcp6_domain_search\n\tnogateway\n"), "Automatic:\n" . $auto->render());
	$chosen = new DhcpcdConfig($clients, defaultGateway6: 'OPT1_SLAAC');
	d6Gw(!$chosen->routes($clients[0]) && $chosen->routes($clients[1]), 'Chosen OPT1_SLAAC routes, the WAN does not.');
	$group = new DhcpcdConfig($clients, defaultGateway6: 'Failover6');
	d6Gw(substr_count($group->render(), "\tnogateway\n") === 2, 'A group or static choice: DefaultGatewayRoute owns the route.');

	// The service configuration reads the saved choice, so a changed choice changes the file and followDefaultGateway restarts dhcpcd.
	$withGroup = ConfigurationDocument::parse(sprintf($xml, '<gateways><defaultgw6>Failover6</defaultgw6></gateways>'));
	d6Gw(substr_count(\FreeSense\Network\Dhcp6\Dhcp6Service::config($withGroup)->render(), "\tnogateway\n") === 2
		&& \FreeSense\Network\Dhcp6\Dhcp6Service::config($withGroup)->render() !== \FreeSense\Network\Dhcp6\Dhcp6Service::config($doc)->render(),
			'The saved choice reaches dhcpcd.conf.');

	// Monitor settings of a dynamic gateway: stored as the 1.2 gateway_item (monitor_disable, gateway=dynamic) and merged into the row.
	$imported = ConfigurationDocument::parse(sprintf($xml, '<gateways><gateway_item><interface>wan</interface><gateway>dynamic</gateway><name>WAN_DHCP6</name>'
		. '<ipprotocol>inet6</ipprotocol><monitor>2001:db8::1</monitor><latencylow>300</latencylow><monitor_disable></monitor_disable><descr>ISP</descr></gateway_item></gateways>'));
	$read = \FreeSense\Network\Gateways\DynamicGatewaySettings::read($imported, 'WAN_DHCP6');
	d6Gw($read === ['monitor' => '2001:db8::1', 'monitor_disabled' => true, 'latencylow' => 300, 'description' => 'ISP'], 'Read 1.2 item: ' . json_encode($read));
	$merged = RoutingLinks::fromDocument($imported, $leases)->defaults['wan6'];
	d6Gw($merged['monitor'] === '2001:db8::1' && $merged['monitor_disabled'] === true && $merged['description'] === 'ISP'
		&& \FreeSense\Network\Gateways\GatewayMonitorSettings::target($merged) === '2001:db8::1', 'Merged row: ' . json_encode($merged));
	\FreeSense\Network\Gateways\DynamicGatewaySettings::save($imported, 'WAN_DHCP6', 'wan', ['latencyhigh' => 900, 'force_down' => true], 'Fibre');
	$after = $imported->saveXML();
	d6Gw(str_contains($after, '<name>WAN_DHCP6</name><ipprotocol>inet6</ipprotocol>') && !str_contains($after, '<monitor>') && !str_contains($after, 'monitor_disable')
		&& preg_match('~<force_down(?:/>|></force_down>)~', $after) === 1 && str_contains($after, '<latencyhigh>900</latencyhigh>')
			&& str_contains($after, '<descr>Fibre</descr>'), "Saved item:\n$after");
	\FreeSense\Network\Gateways\DynamicGatewaySettings::save($doc, 'OPT1_SLAAC', 'opt1', ['interval' => 1000], '');
	d6Gw(
		str_contains($doc->saveXML(),
		'<gateway_item><interface>opt1</interface><gateway>dynamic</gateway><name>OPT1_SLAAC</name><ipprotocol>inet6</ipprotocol><interval>1000</interval></gateway_item>'),
		'A new item: ' . $doc->saveXML());
	$refused = false;
	try { \FreeSense\Network\Gateways\DynamicGatewaySettings::save($doc, 'evil', 'wan', [], ''); } catch (InvalidArgumentException) { $refused = true; }
	d6Gw($refused, 'Only dynamic gateway names are stored.');

	// A saved choice of a dynamic gateway stays owned (no refusal) even while its client waits for a router.
	$selected = ConfigurationDocument::parse(sprintf($xml, '<gateways><defaultgw6>WAN_DHCP6</defaultgw6></gateways>'));
	d6Gw(DefaultGatewaySelection::owned($selected, 6) === 'WAN_DHCP6' && DefaultGatewaySelection::dynamicNames($selected) === ['WAN_DHCP6', 'OPT1_SLAAC'], 'Owned dynamic choice.');
	$refused = false;
	try { DefaultGatewaySelection::owned(ConfigurationDocument::parse(sprintf($xml, '<gateways><defaultgw6>LAN_DHCP6</defaultgw6></gateways>')), 6); }
	catch (InvalidArgumentException) { $refused = true; }
	d6Gw($refused, 'An unknown dynamic name is refused.');
} finally {
	array_map('unlink', glob($dir . '/*') ?: []);
	@rmdir($dir);
}
echo "DHCPv6 dynamic gateway checks passed.\n";
