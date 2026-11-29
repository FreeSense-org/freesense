<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Lease follow-up that replaces pinned kea2fib6 and kea2unbound: prefix delegation routes, lease names in the resolver, the
 * registration policies and resolver options, DHCPv6 static registration, and the DHCPv6 lease list. */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Dhcp\Lease6List;
use FreeSense\Dhcp\LeaseRegistration;
use FreeSense\Dhcp\PrefixDelegationRoutes;
use FreeSense\Dns\DhcpRegistration;
use FreeSense\Dns\ResolverSettings;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function follow(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

$now = 1_800_000_000;
$vars = static fn(string $addr, string $if, ?string $search = null): array => ['ISC' => ['binding-variables' => ['remote-addr' => $addr, 'iface-name' => $if]
	+ ($search === null ? [] : ['domain-search' => $search])]];
$leases6 = [
	['type' => 'IA_PD', 'ip-address' => '2001:db8:100:ff00::', 'prefix-len' => 56, 'state' => 0, 'cltt' => $now - 10, 'valid-lft' => 3600, 'subnet-id' => 1,
		'duid' => '00:01:02:03', 'iaid' => 1, 'user-context' => $vars('fe80::2', 'em0')],
	['type' => 'IA_PD', 'ip-address' => '2001:db8:100:fe00::', 'prefix-len' => 56, 'state' => 0, 'cltt' => $now - 7200, 'valid-lft' => 3600, 'subnet-id' => 1,
		'user-context' => $vars('fe80::3', 'em0')],
	['type' => 'IA_PD', 'ip-address' => '2001:db8:100:fd00::', 'prefix-len' => 56, 'state' => 0, 'cltt' => $now, 'valid-lft' => 3600, 'subnet-id' => 1,
		'user-context' => $vars('fe80::4', 'em9')],
	['type' => 'IA_PD', 'ip-address' => '2001:db8:100:fc00::', 'prefix-len' => 56, 'state' => 2, 'cltt' => $now, 'valid-lft' => 3600, 'subnet-id' => 1,
		'user-context' => $vars('fe80::5', 'em0')],
	['type' => 'IA_NA', 'ip-address' => '2001:db8:1::1001', 'state' => 0, 'cltt' => $now - 5, 'valid-lft' => 3000, 'subnet-id' => 1, 'hostname' => 'laptop.',
		'duid' => '00:01:00:01:aa:bb', 'iaid' => 7, 'user-context' => $vars('fe80::6', 'em0', 'lan.example')],
	['type' => 'IA_NA', 'ip-address' => '2001:db8:1::1002', 'state' => 0, 'cltt' => $now, 'valid-lft' => 3000, 'subnet-id' => 1, 'hostname' => 'bad name"inject'],
	['type' => 'IA_NA', 'ip-address' => '2001:db8:2::5', 'state' => 0, 'cltt' => $now, 'valid-lft' => 3000, 'subnet-id' => 2, 'hostname' => 'other'],
];
// Routes: only active, unexpired delegations through a served interface.
follow(PrefixDelegationRoutes::wanted($leases6, ['em0'], $now) === ['2001:db8:100:ff00::/56' => 'fe80::2%em0'], 'Prefix routes follow active IA_PD leases.');
$record = sys_get_temp_dir() . '/fs-pd-' . bin2hex(random_bytes(6)) . '.json';
$calls = [];
$routes = new PrefixDelegationRoutes($record, static function (array $args) use (&$calls): int { $calls[] = implode(' ', $args); return 0; });
follow($routes->sync(['2001:db8:100:ff00::/56' => 'fe80::2%em0']) === ['added' => 1, 'removed' => 0]
	&& $calls === ['-n -6 add -net 2001:db8:100:ff00::/56 fe80::2%em0'], 'A new delegation adds a route.');
$calls = [];
follow($routes->sync(['2001:db8:100:ff00::/56' => 'fe80::2%em0']) === ['added' => 0, 'removed' => 0] && $calls === [], 'An unchanged delegation runs nothing.');
$routes->sync(['2001:db8:100:ff00::/56' => 'fe80::9%em0']);
follow(end($calls) === '-n -6 change -net 2001:db8:100:ff00::/56 fe80::9%em0', 'A moved delegation changes the route.');
$calls = [];
follow($routes->flush() === ['added' => 0, 'removed' => 1] && $calls === ['-n -6 delete -net 2001:db8:100:ff00::/56'] && $routes->owned() === [],
	'Only owned routes are removed.');
unlink($record);

// Names: only active leases with a plain label in a registering subnet; the client search domain wins over the fallback.
$records = LeaseRegistration::records($leases6, [1 => 'home.example'], 6, $now);
follow($records === ['1.0.0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa. 1000 IN PTR laptop.lan.example.',
	'laptop.lan.example. 1000 IN AAAA 2001:db8:1::1001'], 'Lease records: ' . json_encode($records));
$leases4 = [['ip-address' => '192.0.2.50', 'state' => 0, 'cltt' => $now, 'valid-lft' => 7200, 'subnet-id' => 1, 'hostname' => 'phone'],
	['ip-address' => '192.0.2.51', 'state' => 1, 'cltt' => $now, 'valid-lft' => 7200, 'subnet-id' => 1, 'hostname' => 'declined']];
follow(LeaseRegistration::records($leases4, [1 => 'home.example'], 4, $now) === ['50.2.0.192.in-addr.arpa. 2400 IN PTR phone.home.example.',
	'phone.home.example. 2400 IN A 192.0.2.50'], 'DHCPv4 lease records.');
$include = sys_get_temp_dir() . '/fs-leasedns-' . bin2hex(random_bytes(6)) . '/leases.conf';
$control = [];
$names = new LeaseRegistration($include, null, static function (array $args) use (&$control): int { $control[] = $args; return 0; });
follow($names->sync($records) === ['added' => 2, 'removed' => 0] && count($control) === 2 && $control[0][0] === 'local_data', 'New names are pushed.');
follow(file_get_contents($include) === LeaseRegistration::includeText($records) && $names->current() === $records, 'The include holds the records.');
$control = [];
$names->sync([]);
follow(in_array(['local_data_remove', 'laptop.lan.example.'], $control, true), 'Stale names are removed from the running resolver.');
unlink($include);
rmdir(dirname($include));

// Policies: resolver enabled, subnet policy, then kea6/dnsreg or the resolver's Register DHCP leases.
$base = '<freesense format="2.0"><system><domain>home.example</domain></system><interfaces><lan><enable/><if>em0</if><ipaddrv6>2001:db8:1::1</ipaddrv6>'
	. '<subnetv6>64</subnetv6><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>';
$doc = static fn(string $inner) => ConfigurationDocument::parse($base . $inner . '</freesense>');
$v6 = '<dhcpdv6><lan><enable/><range><from>2001:db8:1::10</from><to>2001:db8:1::20</to></range>%s'
	. '<staticmap><duid>00:01:02:03</duid><ipaddrv6>2001:db8:1::99</ipaddrv6><hostname>nas</hostname><earlydnsregpolicy>%s</earlydnsregpolicy></staticmap></lan></dhcpdv6>';
follow(LeaseRegistration::subnetPolicies($doc(sprintf($v6, '', 'default') . '<kea6><dnsreg/></kea6>'), 6) === [], 'No registration without the resolver.');
follow(LeaseRegistration::subnetPolicies($doc(sprintf($v6, '', 'default') . '<kea6><dnsreg/></kea6><unbound><enable/></unbound>'), 6) === ['lan' => 'home.example'],
	'The server default enables registration.');
follow(LeaseRegistration::subnetPolicies($doc(sprintf($v6, '<dnsregpolicy>disable</dnsregpolicy>', 'default') . '<kea6><dnsreg/></kea6><unbound><enable/></unbound>'), 6) === [],
	'A subnet policy overrides the default.');
follow(LeaseRegistration::subnetPolicies($doc(sprintf($v6, '<domain>v6.example</domain>', 'default') . '<unbound><enable/><regdhcp/></unbound>'), 6) === ['lan' => 'v6.example'],
	'Register DHCP leases on the resolver page is a server default too.');
follow(LeaseRegistration::wanted($doc(sprintf($v6, '<dnsregpolicy>enable</dnsregpolicy>', 'default') . '<unbound><enable/></unbound>')), 'The include is wanted.');

// Static registration of DHCPv6 mappings: early registration chain, or Register DHCP static mappings with an enabled server.
$names6 = static fn(DOMDocument $d) => array_values(array_filter(DhcpRegistration::records($d, []), static fn(array $r): bool => str_contains($r[1][0], ':')));
follow($names6($doc(sprintf($v6, '', 'enable'))) === [['nas.home.example', ['2001:db8:1::99']]], 'Early registration of a DHCPv6 mapping.');
follow($names6($doc(sprintf($v6, '', 'default'))) === [], 'No registration by default.');
follow($names6($doc(sprintf($v6, '', 'default') . '<kea6><earlydnsreg/></kea6>')) === [['nas.home.example', ['2001:db8:1::99']]], 'The kea6 early default.');
follow($names6($doc(sprintf($v6, '', 'disable') . '<unbound><enable/><regdhcpstatic/></unbound>')) === [['nas.home.example', ['2001:db8:1::99']]],
	'Register DHCP static mappings registers named mappings of an enabled server.');

// Resolver options are effective and validated.
$resolver = $doc(sprintf($v6, '', 'default') . '<unbound><enable/><active_interface>lo0</active_interface></unbound>');
$service = ResolverSettings::fromDocument($resolver)->serviceSettings();
follow($service['regdhcp'] === false && $service['regdhcpstatic'] === false, 'Registration options default to off.');
$service = ResolverSettings::replaceService($resolver, $service['revision'], true, ['lo0'], null, true, true);
follow($service['regdhcp'] && $service['regdhcpstatic'] && str_contains($resolver->saveXML(), '<regdhcp/><regdhcpstatic/>'), 'Pinned regdhcp/regdhcpstatic flags.');
$noServer = $doc('<unbound><enable/></unbound>');
try {
	ResolverSettings::replaceService($noServer, ResolverSettings::fromDocument($noServer)->serviceSettings()['revision'], true, ['lo0'], null, true);
	throw new RuntimeException('Registration without a DHCP server was accepted.');
} catch (InvalidField $error) {
	follow($error->field === 'regdhcp', 'The registration error names its field.');
}

// DHCPv6 lease list.
$rows = array_values(array_filter(array_map(static fn(array $l): ?array => Lease6List::project($l, [1 => ['role' => 'lan']], ['00:01:02:03'], $now), $leases6)));
$page = Lease6List::page($rows, '', 'active', 'all', 1);
follow($page['total'] === 5 && $page['leases'][0]['type'] === 'na', 'Active leases and prefixes: ' . json_encode(array_column($page['leases'], 'address')));
follow(Lease6List::page($rows, 'laptop', 'all', 'all', 1)['leases'][0]['address'] === '2001:db8:1::1001', 'Search by host name.');
follow(Lease6List::page($rows, '', 'all', 'pd', 1)['total'] === 4 && Lease6List::page($rows, '', 'expired', 'all', 1)['total'] === 1, 'Type and state filters.');
follow(array_column(array_filter($rows, static fn(array $r): bool => $r['reserved']), 'address') === ['2001:db8:100:ff00::/56'], 'Static mappings are marked by DUID.');
echo "DhcpLeaseFollowUpTest passed\n";
