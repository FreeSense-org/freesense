<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Network\Dhcp6\Dhcp6Client;
use FreeSense\Network\Dhcp6\Dhcp6Lease;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function d6Lease(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

// The hook environment dhcpcd 10.5 passes (recorded natively on the builder, synthetic documentation addresses).
$bound = ['reason' => 'BOUND6', 'interface' => 'epair0b', 'new_dhcp6_ia_na1_ia_addr1' => '2001:DB8:FFFF::100',
	'new_dhcp6_ia_pd1_prefix1' => '2001:db8:1200::', 'new_dhcp6_ia_pd1_prefix1_length' => '56',
	'new_dhcp6_name_servers' => '2001:db8:ffff::53 bogus', 'new_dhcp6_domain_search' => 'example.test bad_domain!'];
$record = Dhcp6Lease::fromEnvironment($bound, 100);
d6Lease($record['addresses'] === ['2001:db8:ffff::100'] && $record['prefixes'] === ['2001:db8:1200::/56'] && $record['dns'] === ['2001:db8:ffff::53']
	&& $record['domains'] === ['example.test'] && $record['reason'] === 'BOUND6' && $record['time'] === 100, 'BOUND6: ' . json_encode($record));
$ra = Dhcp6Lease::fromEnvironment(['reason' => 'ROUTERADVERT', 'interface' => 'epair0b', 'nd1_from' => 'fe80::5a9c:fcff:fe10:b46c'], 101, $record);
d6Lease($ra['router'] === 'fe80::5a9c:fcff:fe10:b46c' && $ra['prefixes'] === ['2001:db8:1200::/56'], 'RA keeps the lease and adds the router.');
$gone = Dhcp6Lease::fromEnvironment(['reason' => 'RELEASE6', 'interface' => 'epair0b'], 102, $ra);
d6Lease($gone['addresses'] === [] && $gone['prefixes'] === [] && $gone['router'] === 'fe80::5a9c:fcff:fe10:b46c', 'RELEASE6 clears the lease.');
$delegated = Dhcp6Lease::fromEnvironment(['reason' => 'DELEGATED6', 'interface' => 'epair1a', 'new_delegated_dhcp6_prefix' => '2001:db8:1200:1:5a9c:fcff:fe10:52dd/64'], 103);
d6Lease($delegated['delegated'] === '2001:db8:1200:1:5a9c:fcff:fe10:52dd/64', 'DELEGATED6 records the LAN prefix.');
foreach ([['reason' => 'BOUND6', 'interface' => '../etc'], ['reason' => 'EVIL', 'interface' => 'em0'], ['interface' => 'em0']] as $bad) {
	d6Lease(Dhcp6Lease::fromEnvironment($bad, 1) === null, 'Refused: ' . json_encode($bad));
}
d6Lease(Dhcp6Lease::fromEnvironment(['reason' => 'DELEGATED6', 'interface' => 'em1', 'new_delegated_dhcp6_prefix' => 'x/64'],
	1)['delegated'] === null, 'An invalid prefix is dropped.');

// Records on disk: one file per interface, merged across calls, cleared on stop.
$dir = sys_get_temp_dir() . '/fs-d6lease-' . getmypid();
try {
	$leases = new Dhcp6Lease($dir);
	$leases->record($bound, 200);
	$leases->record(['reason' => 'ROUTERADVERT', 'interface' => 'epair0b', 'nd1_from' => 'fe80::1'], 201);
	$read = $leases->read('epair0b');
	d6Lease($read['prefixes'] === ['2001:db8:1200::/56'] && $read['router'] === 'fe80::1' && $read['reason'] === 'ROUTERADVERT', 'Merged record: ' . json_encode($read));
	d6Lease((fileperms($dir . '/epair0b.json') & 0777) === 0644 && $leases->read('../x') === null && $leases->read('em9') === null, 'File mode and refusals.');
	$leases->clear(['epair0b']);
	d6Lease($leases->read('epair0b') === null, 'Cleared.');
} finally {
	array_map('unlink', glob($dir . '/*') ?: []);
	@rmdir($dir);
}

// Learned name servers and search domains: the 1.2 files GeneralApply reads; unchanged content reports no change.
$etc = sys_get_temp_dir() . '/fs-d6etc-' . getmypid();
mkdir($etc);
try {
	$names = new \FreeSense\Network\Dhcp6\Dhcp6NameServers($etc);
	d6Lease($names->update('wan', ['2001:db8:ffff::53', 'bogus', '2001:db8:ffff::53'], ['example.test', 'bad domain']), 'First write changes.');
	d6Lease(file_get_contents($etc . '/nameserver_v6wan') === "2001:db8:ffff::53\n" && file_get_contents($etc . '/searchdomain_v6wan') === "example.test\n", 'File contents.');
	d6Lease(!$names->update('wan', ['2001:db8:ffff::53'], ['example.test']), 'Same content: no change.');
	d6Lease($names->remove('wan') && !is_file($etc . '/nameserver_v6wan') && !is_file($etc . '/searchdomain_v6wan') && !$names->remove('wan'), 'Removal.');
	$refused = false;
	try { $names->update('../x', [], []); } catch (InvalidArgumentException) { $refused = true; }
	d6Lease($refused, 'An invalid role is refused.');
} finally {
	array_map('unlink', glob($etc . '/*') ?: []);
	rmdir($etc);
}

// The supervised argument vector and process title the native dhcpcd shows.
d6Lease(Dhcp6Client::arguments('/var/run/freesense-dhcp6/dhcpcd.conf') === ['-B', '-M', '-f', '/var/run/freesense-dhcp6/dhcpcd.conf']
	&& Dhcp6Client::TITLE === 'dhcpcd: [manager] [ip6]', 'dhcpcd argument vector.');
echo "DHCPv6 lease record checks passed.\n";
