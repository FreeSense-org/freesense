<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Kea DHCPv6 configuration from a pinned 1.2 dhcpdv6 fixture (synthetic): subnets, pools, prefix delegation, options, reservations,
 * tracked prefixes, custom JSON, relay exclusion and the live prefix lookup. */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Dhcp\Dhcp6Interfaces;
use FreeSense\Dhcp\Dhcp6Prefix;
use FreeSense\Dhcp\Dhcp6Server;
use FreeSense\Dhcp\KeaCustomConfig;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

function check6(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

$interfaces = '<interfaces><lan><enable/><if>em0</if><descr>LAN</descr><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet>'
	. '<ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan>'
	. '<wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr><ipaddrv6>dhcp6</ipaddrv6></wan>'
	. '<opt1><enable/><if>em2</if><descr>GUEST</descr><ipaddrv6>track6</ipaddrv6><track6-interface>wan</track6-interface><track6-prefix-id>1</track6-prefix-id></opt1></interfaces>';
$custom = base64_encode('{"valid-lifetime": 900, "option-data": [{"name": "preference", "data": "10"}]}');
$lan = '<lan><enable/><range><from>2001:db8:1::1000</from><to>2001:db8:1::1fff</to></range>'
	. '<prefixrange><from></from><to></to><prefixlength></prefixlength></prefixrange>'
	. '<pdprefix>2001:db8:100::</pdprefix><pdprefixlen>48</pdprefixlen><pddellen>56</pddellen>'
	. '<defaultleasetime>3600</defaultleasetime><maxleasetime>7200</maxleasetime><netmask></netmask>'
	. '<dnsserver>2001:db8:53::1</dnsserver><dhcp6c-dns>enabled</dhcp6c-dns><domain>lan.example</domain><domainsearchlist>a.example;b.example</domainsearchlist>'
	. '<ddnsdomain></ddnsdomain><ntpserver>2001:db8:123::1</ntpserver><tftp></tftp><ldap></ldap><netboot></netboot><bootfile_url>tftp://boot.example/x.efi</bootfile_url>'
	. '<denyunknown>class</denyunknown><dnsregpolicy>enable</dnsregpolicy><earlydnsregpolicy>default</earlydnsregpolicy>'
	. '<ramode>managed</ramode><rapriority>medium</rapriority>'
	. '<pool><range><from>2001:db8:1::3000</from><to>2001:db8:1::30ff</to></range><domain>pool.example</domain><dnsserver>2001:db8:53::2</dnsserver>'
	. '<descr>Printers</descr><custom_kea_config>' . $custom . '</custom_kea_config></pool>'
	. '<staticmap><duid>00:01:00:01:2a:3b:4c:5d:00:11:22:33:44:55</duid><ipaddrv6>2001:db8:1::50</ipaddrv6><hostname>nas</hostname>'
	. '<descr>NAS</descr><earlydnsregpolicy>enable</earlydnsregpolicy><filename></filename><rootpath></rootpath><pdprefix>2001:db8:100:ff00::/56</pdprefix>'
	. '<custom_kea_config></custom_kea_config></staticmap></lan>';
$opt1 = '<opt1><enable/><range><from>::100</from><to>::1ff</to></range><dhcp6c-dns>disabled</dhcp6c-dns>'
	. '<staticmap><duid>00-03-00-01-02-00-00-00-00-01</duid><ipaddrv6>::42</ipaddrv6><hostname>cam one</hostname></staticmap></opt1>';
$document = static fn(string $extra = '', string $section = '') => ConfigurationDocument::parse('<freesense format="2.0"><system><domain>home.example</domain>'
	. '<dnsserver>2001:db8:dead::53</dnsserver></system>' . $interfaces . '<dhcpdv6>' . ($section ?: $lan . $opt1) . '</dhcpdv6>' . $extra . '</freesense>');

$offered = Dhcp6Interfaces::offered($document());
check6(array_keys($offered) === ['lan', 'opt1'] && $offered['lan']['mode'] === 'static' && $offered['opt1']['mode'] === 'track6'
	&& $offered['opt1']['tracks'] === 'wan', 'Offered interfaces follow pinned dhcp6_server_offered(): static or track6, internal only.');

$live = "em0: flags=8843<UP,BROADCAST,RUNNING> mtu 1500\n\tinet6 2001:db8:1::1/64\n"
	. "em2: flags=8843<UP,BROADCAST,RUNNING> mtu 1500\n\tinet6 2001:db8:77:1::1/64\n";
$snapshot = IfconfigFixture::snapshot($live);
$lanPrefix = Dhcp6Interfaces::live($document(), $snapshot, 'lan');
$optPrefix = Dhcp6Interfaces::live($document(), $snapshot, 'opt1');
check6($lanPrefix?->network === '2001:db8:1::/64' && !$lanPrefix->tracked, 'The static prefix is confirmed live.');
check6($optPrefix?->network === '2001:db8:77:1::/64' && $optPrefix->tracked && $optPrefix->merge('::100') === '2001:db8:77:1::100',
	'A tracked prefix supplies the upper 64 bits of suffix ranges.');
check6(Dhcp6Interfaces::live($document(), IfconfigFixture::snapshot("em0: flags=8843<UP,BROADCAST,RUNNING> mtu 1500\n"), 'lan') === null,
	'A missing static address yields no prefix.');

$server = Dhcp6Server::fromDocument($document(), ['lan' => $lanPrefix, 'opt1' => $optPrefix]);
$json = json_decode($server->render('/var/db/freesense-kea6'), true, flags: JSON_THROW_ON_ERROR)['Dhcp6'];
[$s1, $s2] = $json['subnet6'];
check6($server->devices === ['em0', 'em2'] && $json['interfaces-config']['interfaces'] === ['em0', 'em2'], 'Kea listens on the served interfaces.');
check6($s1['id'] === 1 && $s1['subnet'] === '2001:db8:1::/64' && $s1['interface'] === 'em0' && $s2['id'] === 2 && $s2['subnet'] === '2001:db8:77:1::/64',
	'Subnet IDs are dhcpdv6 positions plus one.');
check6($s1['pd-pools'] === [['prefix' => '2001:db8:100::', 'prefix-len' => 48, 'delegated-len' => 56]], 'Prefix delegation pool from pdprefix/pdprefixlen/pddellen.');
check6($s1['valid-lifetime'] === 3600 && $s1['max-valid-lifetime'] === 7200, 'Lease times are per subnet.');
$options = array_column($s1['option-data'], 'data', 'name');
check6($options === ['domain-search' => 'lan.example, a.example, b.example', 'dns-servers' => '2001:db8:53::1', 'sntp-servers' => '2001:db8:123::1',
	'bootfile-url' => 'tftp://boot.example/x.efi'], 'Subnet options follow the pinned order and sources.');
check6($s1['pools'][0] === ['pool' => '2001:db8:1::1000 - 2001:db8:1::1fff', 'client-classes' => ['pool_lan_0']], 'The primary pool inherits subnet options.');
check6($s1['pools'][1]['pool'] === '2001:db8:1::3000 - 2001:db8:1::30ff' && $s1['pools'][1]['valid-lifetime'] === 900
	&& array_column($s1['pools'][1]['option-data'], 'data', 'name') === ['preference' => '10'], 'Pool custom JSON overrides the pool (option-data replaced as a list).');
check6(in_array(['name' => 'pool_lan_0', 'test' => "member('KNOWN')"], $json['client-classes'], true)
	&& in_array(['name' => 'pool_lan_1', 'test' => "member('ALL')"], $json['client-classes'], true), 'Deny unknown maps to a KNOWN class test.');
check6($s1['reservations'] === [['duid' => '00:01:00:01:2a:3b:4c:5d:00:11:22:33:44:55', 'ip-addresses' => ['2001:db8:1::50'],
	'prefixes' => ['2001:db8:100:ff00::/56'], 'hostname' => 'nas']], 'Static mapping reservation with prefix.');
check6($s2['reservations'] === [['duid' => '00:03:00:01:02:00:00:00:00:01', 'ip-addresses' => ['2001:db8:77:1::42'], 'hostname' => 'cam_one']],
	'Tracked mapping merges the prefix; the host name spaces become underscores like the pinned code.');
check6(array_column($s2['option-data'], 'data', 'name') === ['domain-search' => 'home.example']
	&& $s2['pools'][0]['pool'] === '2001:db8:77:1::100 - 2001:db8:77:1::1ff',
	'DNS disabled omits dns-servers (the system domain is still searched); tracked range merged.');
check6(array_column($json['hooks-libraries'], 'library') === ['libdhcp_lease_cmds.so', 'libdhcp_run_script.so']
	&& $json['hooks-libraries'][1]['parameters']['name'] === Dhcp6Server::HOOK_SCRIPT, 'Lease commands and the lease event hook are loaded.');
check6($json['control-sockets'][0]['socket-name'] === '/var/db/freesense-kea6/control.sock' && $json['lease-database']['name'] === '/var/db/freesense-kea6/leases6.csv',
	'Private socket and lease file.');
check6($server->subnets[1]['role'] === 'lan' && $server->subnets[2]['device'] === 'em2', 'The subnet summary names role and device.');

// A tracked interface without a prefix is skipped; DNS default is the resolver address when enabled and no servers are set.
$noDns = str_replace('<dnsserver>2001:db8:53::1</dnsserver>', '', $lan);
$resolverOn = Dhcp6Server::fromDocument($document('<unbound><enable/></unbound>', $noDns), ['lan' => $lanPrefix]);
$opts = array_column(json_decode($resolverOn->render('/var/db/k6'), true)['Dhcp6']['subnet6'][0]['option-data'], 'data', 'name');
check6($opts['dns-servers'] === '2001:db8:1::1', 'With the resolver enabled the interface address is the DNS server.');
$resolverOff = Dhcp6Server::fromDocument($document('', $noDns), ['lan' => $lanPrefix]);
$opts = array_column(json_decode($resolverOff->render('/var/db/k6'), true)['Dhcp6']['subnet6'][0]['option-data'], 'data', 'name');
check6($opts['dns-servers'] === '2001:db8:dead::53', 'Otherwise the system IPv6 DNS servers are used.');

// Global custom JSON, relay exclusion and the disabled server.
$global = '<kea6><loglevel>INFO</loglevel><custom_kea_config>' . base64_encode('{"renew-timer": 1000}') . '</custom_kea_config></kea6>';
$merged = json_decode(Dhcp6Server::fromDocument($document($global), ['lan' => $lanPrefix])->render('/var/db/k6'), true)['Dhcp6'];
check6($merged['renew-timer'] === 1000 && $merged['loggers'][0]['severity'] === 'INFO', 'Global custom JSON and log level apply.');
check6(Dhcp6Server::fromDocument($document('<dhcrelay6><enable/><interface>lan</interface><server>2001:db8::9</server></dhcrelay6>'), ['lan' => $lanPrefix]) === null,
	'An enabled DHCPv6 relay keeps the server off.');
check6(Dhcp6Server::fromDocument($document('', str_replace('<lan><enable/>', '<lan>', $lan)), ['lan' => $lanPrefix]) === null, 'A disabled interface serves nothing.');
foreach (['{"hooks-libraries": []}', '{"x": {"socket-name": "/tmp/s"}}', '[1]', '{bad'] as $refused) {
	try {
		KeaCustomConfig::decode($refused, 'customKeaConfig');
		throw new RuntimeException("Accepted custom configuration $refused.");
	} catch (InvalidField) {
	}
}
check6(KeaCustomConfig::merge(['a' => ['b' => 1, 'c' => 2], 'l' => [1, 2]], ['a' => ['b' => 3], 'l' => [9]]) === ['a' => ['b' => 3, 'c' => 2], 'l' => [9]],
	'Recursive override merge: objects merge, lists replace.');
check6(Dhcp6Prefix::networkOf('2001:db8:1:2ff:3::9', 56) === '2001:db8:1:200::/56', 'Prefix network calculation.');
echo "Dhcp6ServerConfigTest passed\n";
