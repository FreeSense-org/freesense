<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Cloud first boot: what is read from a datasource, and which card gets which role. Synthetic data only.
use FreeSense\Cloud\CloudMetadata;
use FreeSense\Cloud\CloudNetwork;
use FreeSense\Cloud\InvalidMetadata;
use FreeSense\Cloud\RoleAssignment;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function check(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

function refused(callable $run, string $why): void {
	try {
		$run();
	} catch (InvalidMetadata) {
		return;
	}
	throw new RuntimeException("Refused: $why");
}

$key = 'ssh-ed25519 ' . base64_encode(str_repeat('k', 32)) . ' operator@example';
$base = ['v1' => ['hostname' => 'fw'], 'ds' => ['meta_data' => ['instance-id' => 'i-0001', 'local-hostname' => 'fw.lab.example', 'public_keys' => ['a' => $key]]]];

// 1. Names, keys, time zone, management networks and the Fleet seed.
$data = CloudMetadata::fromQuery($base);
check($data->instanceId === 'i-0001' && $data->hostname === 'fw' && $data->domain === 'lab.example' && $data->sshKeys === [$key] && $data->timezone === null,
	'The datasource name keeps its domain; keys come from the metadata.');
$full = CloudMetadata::fromQuery($base + ['fqdn' => 'edge.example.', 'timezone' => 'Europe/Berlin', 'ssh_authorized_keys' => [$key, $key],
	'freesense' => ['management_cidrs' => ['192.0.2.77/24', '2001:db8::5/32', '198.51.100.9'], 'interfaces' => [['match' => 'vtnet1', 'role' => 'wan']],
		'fleet' => ['version' => 1, 'mode' => 'pin', 'link' => 'https://fleet.example/join']]]);
check($full->hostname === 'edge' && $full->domain === 'example' && $full->timezone === 'Europe/Berlin' && $full->sshKeys === [$key]
	&& $full->managementCidrs === ['192.0.2.0/24', '2001:db8::/32', '198.51.100.9/32'] && $full->roles === ['vtnet1' => 'wan']
	&& $full->fleetSeed['mode'] === 'pin', 'Cloud-config values win and networks are normalized.');
refused(static fn() => CloudMetadata::fromQuery([]), 'no instance ID');
refused(static fn() => CloudMetadata::fromQuery(['hostname' => 'a_b!'] + $base), 'host name');
refused(static fn() => CloudMetadata::fromQuery(['timezone' => '../etc/passwd'] + $base), 'time zone');
refused(static fn() => CloudMetadata::fromQuery(['ssh_authorized_keys' => ['ssh-ed25519 !!!']] + $base), 'SSH key');
refused(static fn() => CloudMetadata::fromQuery(['ssh_authorized_keys' => ["$key\ncommand=x"]] + $base), 'two lines in a key');
refused(static fn() => CloudMetadata::fromQuery(['ssh_authorized_keys' => []] + $base, true), 'declared keys that did not arrive');
refused(static fn() => CloudMetadata::fromQuery(['freesense' => ['management_cidrs' => ['any']]] + $base), 'management network');
refused(static fn() => CloudMetadata::fromQuery(['freesense' => ['fleet' => ['version' => 1, 'mode' => 'pin', 'link' => 'http://x']]] + $base), 'seed link');

// 2. The three network forms.
$openStack = CloudNetwork::interfaces(['links' => [['id' => 'l0', 'ethernet_mac_address' => 'AA:BB:CC:0:1:2', 'mtu' => 1450], ['id' => 'l1']],
	'networks' => [['link' => 'l0', 'type' => 'ipv4', 'ip_address' => '192.0.2.10', 'netmask' => '255.255.255.0', 'gateway' => '192.0.2.1'],
		['link' => 'l1', 'type' => 'ipv4_dhcp'], ['link' => 'l1', 'type' => 'ipv6_slaac']],
	'services' => [['type' => 'dns', 'address' => '192.0.2.53']]]);
check($openStack[0]->mac === 'aa:bb:cc:00:01:02' && $openStack[0]->addresses === ['192.0.2.10/24'] && $openStack[0]->gateway4 === '192.0.2.1'
	&& $openStack[0]->defaultRoute && $openStack[0]->mtu === 1450 && $openStack[0]->dns === ['192.0.2.53'] && $openStack[1]->dhcp4 && $openStack[1]->slaac,
	'OpenStack network data.');
$netplan = CloudNetwork::interfaces(['version' => 2, 'ethernets' => [
	'inside' => ['match' => ['macaddress' => '02:00:00:00:00:02'], 'addresses' => ['198.51.100.1/24']],
	'outside' => ['set-name' => 'vtnet0', 'dhcp4' => true, 'routes' => [['to' => 'default', 'via' => '2001:db8::1']],
		'nameservers' => ['addresses' => ['2001:db8::53']]]]]);
check($netplan[0]->name === 'inside' && !$netplan[0]->defaultRoute && $netplan[1]->name === 'vtnet0' && $netplan[1]->defaultRoute
	&& $netplan[1]->gateway6 === '2001:db8::1' && $netplan[1]->dns === ['2001:db8::53'], 'Network config version 2.');
check(CloudNetwork::interfaces(null) === [] && CloudNetwork::interfaces(['interfaces' => [['name' => 'vtnet0', 'dhcp4' => true]]])[0]->dhcp4, 'A plain list, or nothing.');
refused(static fn() => CloudNetwork::interfaces(['interfaces' => [['name' => 'a'], ['name' => 'a']]]), 'duplicate interface');
refused(static fn() => CloudNetwork::interfaces(['interfaces' => [['name' => 'a', 'addresses' => ['192.0.2.1']]]]), 'address without prefix');
refused(static fn() => CloudNetwork::interfaces(['interfaces' => [['name' => 'a', 'mtu' => 100]]]), 'MTU');
refused(static fn() => CloudNetwork::interfaces(['interfaces' => [['name' => 'a', 'gateway4' => '2001:db8::1']]]), 'gateway family');
refused(static fn() => CloudNetwork::interfaces(['links' => [['id' => 'l']], 'networks' => [['link' => 'x', 'type' => 'ipv4']]]), 'unknown link');
refused(static fn() => CloudNetwork::interfaces(['links' => [['id' => 'l']], 'networks' => [['link' => 'l', 'type' => 'ipv4', 'ip_address' => '192.0.2.2', 'netmask' => '255.0.255.0']]]),
	'netmask with a gap');

// 3. Roles: default route is WAN, then LAN, then OPT; an explicit mapping wins.
$cards = [['name' => 'vtnet0', 'mac' => '02:00:00:00:00:02'], ['name' => 'vtnet1', 'mac' => '02:00:00:00:00:03'], ['name' => 'vtnet2', 'mac' => '02:00:00:00:00:04']];
$described = CloudNetwork::interfaces(['interfaces' => [['name' => 'vtnet0'], ['name' => 'vtnet1', 'default_route' => true], ['mac' => '02:00:00:00:00:04']]]);
$roles = RoleAssignment::assign($described, $cards);
check($roles['wan']->device === 'vtnet1' && $roles['lan']->device === 'vtnet0' && $roles['opt1']->device === 'vtnet2', 'Roles by default route and order.');
$roles = RoleAssignment::assign($described, $cards, ['vtnet2' => 'wan', 'vtnet0' => 'opt3']);
check($roles['wan']->device === 'vtnet2' && $roles['opt3']->device === 'vtnet0' && $roles['lan']->device === 'vtnet1', 'An explicit mapping wins.');
$none = RoleAssignment::assign([], $cards);
check($none['wan']->device === 'vtnet0' && $none['wan']->dhcp4 && !$none['lan']->dhcp4, 'Without metadata the first card uses DHCP.');
$only = RoleAssignment::assign(CloudNetwork::interfaces(['interfaces' => [['name' => 'vtnet0', 'addresses' => ['192.0.2.10/24', '2001:db8::10/64'], 'gateway4' => '192.0.2.1']]]),
	[$cards[0]]);
check(array_keys($only) === ['wan'] && $only['wan']->dhcp4 && $only['wan']->addresses === ['2001:db8::10/64'] && $only['wan']->gateway4 === null,
	'One card is WAN and keeps IPv4 by DHCP.');
refused(static fn() => RoleAssignment::assign($described, [$cards[0]]), 'a card that is not present');
refused(static fn() => RoleAssignment::assign([], []), 'no card');
refused(static fn() => RoleAssignment::assign($described, $cards, ['vtnet0' => 'wan', 'vtnet1' => 'wan']), 'role twice');
refused(static fn() => RoleAssignment::assign($described, $cards, ['nothing' => 'wan']), 'unknown match');
refused(static fn() => RoleAssignment::assign(CloudNetwork::interfaces(['interfaces' => [['name' => 'vtnet0', 'default_route' => true], ['name' => 'vtnet1', 'default_route' => true]]]), $cards),
	'two default routes');
// 4. Network config version 1, as Proxmox's Cloud-Init drive writes it (NoCloud, its default for non-Windows guests). The
// fixtures are the datasource query's JSON in the layout of nocloud_network() in proxmox/qemu-server
// src/PVE/QemuServer/Cloudinit.pm (commit bd451bedb533, read 2026-11-29): a `physical` entry per netN with an ipconfigN,
// named ethN, lower-case `mac_address`; `static` has `address` and a dotted `netmask`, `static6` an address with prefix;
// `gateway` only when set; a last `nameserver` entry with `address` and `search`. Synthetic addresses.
$proxmox = static fn(string $name): array => json_decode(file_get_contents(__DIR__ . "/fixtures/cloud/$name.json"), true, 16, JSON_THROW_ON_ERROR);
$two = [['name' => 'vtnet0', 'mac' => 'bc:24:11:00:00:01'], ['name' => 'vtnet1', 'mac' => 'bc:24:11:00:00:02']];
[$wan, $lan] = CloudNetwork::interfaces($proxmox('proxmox-dhcp-wan'));
check($wan->name === 'eth0' && $wan->mac === 'bc:24:11:00:00:01' && $wan->dhcp4 && $wan->slaac && !$wan->defaultRoute && $wan->addresses === []
	&& $lan->addresses === ['192.168.50.1/24', 'fd00:50::1/64'] && !$lan->dhcp4 && !$lan->defaultRoute && $lan->gateway4 === null
	&& $wan->dns === ['192.0.2.53', '2001:db8::53'] && $lan->dns === $wan->dns, 'Proxmox: DHCP and SLAAC beside static addresses, DNS entry.');
$roles = RoleAssignment::assign([$wan, $lan], $two);
check($roles['wan']->device === 'vtnet0' && $roles['lan']->device === 'vtnet1', 'The cards are matched by MAC; eth0 is only a name.');
// The DHCP card listed second: it is still the WAN, so management stays on the static card.
$roles = RoleAssignment::assign(CloudNetwork::interfaces($proxmox('proxmox-lan-first')), $two);
check($roles['wan']->device === 'vtnet1' && $roles['wan']->dhcp4 && $roles['lan']->device === 'vtnet0' && $roles['lan']->addresses === ['192.168.50.1/24'],
	'Without any gateway the DHCP card is WAN, not the first one.');
[$inner, $outer] = CloudNetwork::interfaces($proxmox('proxmox-static-wan'));
check(!$inner->defaultRoute && $outer->defaultRoute && $outer->gateway4 === '198.51.100.1' && $outer->gateway6 === '2001:db8:1::1'
	&& $outer->addresses === ['198.51.100.10/24', '2001:db8:1::10/64'] && $outer->dhcp6 === false, 'Proxmox static WAN: dotted netmask and gateways.');
$roles = RoleAssignment::assign([$inner, $outer], $two);
check($roles['wan']->device === 'vtnet1' && $roles['lan']->device === 'vtnet0', 'The gateway decides the WAN.');
check(CloudMetadata::fromQuery(['network' => $proxmox('proxmox-dhcp-wan')] + $base)->interfaces[1]->addresses[0] === '192.168.50.1/24',
	'Version 1 arrives through the datasource query.');

$one = static fn(array ...$entries): array => CloudNetwork::interfaces(['version' => 1, 'config' => $entries]);
$card = static fn(array ...$subnets): array => ['type' => 'physical', 'name' => 'eth0', 'mac_address' => 'bc:24:11:00:00:01', 'subnets' => $subnets];
$other = $one($card(['type' => 'dhcp', 'mtu' => 1450, 'dns_nameservers' => '192.0.2.9'], ['type' => 'dhcp6'],
	['type' => 'static', 'address' => '192.0.2.10/24', 'routes' => [['network' => '0.0.0.0', 'netmask' => '0.0.0.0', 'gateway' => '192.0.2.1'],
		['destination' => '203.0.113.0/24', 'gateway' => '192.0.2.2']]]), ['type' => 'loopback'])[0];
check($other->dhcp4 && $other->dhcp6 && $other->mtu === 1450 && $other->dns === ['192.0.2.9'] && $other->gateway4 === '192.0.2.1' && $other->defaultRoute,
	'Subnet DNS, MTU and a default route.');
check($one() === [] && CloudNetwork::interfaces(['version' => 1, 'config' => 'disabled']) === [], 'Nothing described.');
foreach (['bond' => ['type' => 'bond'], 'vlan' => ['type' => 'vlan'], 'bridge' => ['type' => 'bridge'], 'no type' => [],
	'default route alone' => ['type' => 'route', 'destination' => '0.0.0.0/0', 'gateway' => '192.0.2.1']] as $why => $entry) {
	refused(static fn() => $one($card(['type' => 'dhcp4']), $entry), "version 1: $why");
}
foreach (['subnet type' => ['type' => 'pppoe'], 'no netmask' => ['type' => 'static', 'address' => '192.0.2.10'], 'no address' => ['type' => 'static'],
	'gateway' => ['type' => 'static', 'address' => '192.0.2.10/24', 'gateway' => 'x'], 'DNS' => ['type' => 'dhcp4', 'dns_nameservers' => ['x']]] as $why => $subnet) {
	refused(static fn() => $one($card($subnet)), "version 1: $why");
}
refused(static fn() => $one(['type' => 'physical', 'subnets' => []]), 'version 1: no name and no MAC');

// ConfigDrive and OpenStack network data as cloud-init converts it (cloudinit/sources/helpers/openstack.py convert_net_json,
// 25.2): version 1 with routes, per-subnet DNS, an IPv6 netmask written as an address and a service as nameserver.
[$outer, $inner] = CloudNetwork::interfaces(['version' => 1, 'config' => [
	['type' => 'physical', 'name' => 'vtnet0', 'mac_address' => 'fa:16:3e:00:00:01', 'mtu' => 1450, 'subnets' => [
		['type' => 'static', 'ipv4' => true, 'address' => '198.51.100.20', 'netmask' => '255.255.255.0', 'dns_nameservers' => ['192.0.2.53'],
			'routes' => [['network' => '0.0.0.0', 'netmask' => '0.0.0.0', 'gateway' => '198.51.100.1']]],
		['type' => 'static6', 'ipv6' => true, 'address' => '2001:db8:2::20', 'netmask' => 'ffff:ffff:ffff:ffff::',
			'routes' => [['network' => '::', 'netmask' => '::', 'gateway' => '2001:db8:2::1']]]]],
	['type' => 'physical', 'mac_address' => 'fa:16:3e:00:00:02', 'subnets' => [['type' => 'static', 'address' => '10.1.0.5', 'netmask' => '255.255.0.0']]],
	['type' => 'nameserver', 'address' => '192.0.2.54']]]);
check($outer->addresses === ['198.51.100.20/24', '2001:db8:2::20/64'] && $outer->gateway4 === '198.51.100.1' && $outer->gateway6 === '2001:db8:2::1'
	&& $outer->defaultRoute && $outer->mtu === 1450 && $outer->dns === ['192.0.2.53', '192.0.2.54'] && $inner->addresses === ['10.1.0.5/16']
	&& !$inner->defaultRoute, 'Converted OpenStack network data.');
check(CloudNetwork::interfaces(['network' => ['version' => 2, 'ethernets' => ['a' => ['dhcp4' => true]]]])[0]->dhcp4
	&& CloudNetwork::interfaces(['version' => 2]) === [], 'A wrapped network-config, and one that describes nothing.');
refused(static fn() => CloudNetwork::interfaces(['wifis' => []]), 'a form that is not known');
echo "Cloud metadata checks passed.\n";
