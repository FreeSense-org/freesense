<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* DHCPv6 high availability as pinned services_kea6_configure(): kea6/ha storage with the 1.2 names, validation, the libdhcp_ha.so
 * hot-standby hook (peers, roles, URLs, timers) and the TLS files. Synthetic PEM placeholders only. */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Dhcp\Dhcp6GlobalSettings;
use FreeSense\Dhcp\Dhcp6HighAvailability as Ha;
use FreeSense\Dhcp\Dhcp6Prefix;
use FreeSense\Dhcp\Dhcp6Server;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function haCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

$pem = static fn(string $kind): string => base64_encode("-----BEGIN $kind-----\nU1lOVEhFVElD\n-----END $kind-----\n");
$pki = '<ca><refid>ca1</refid><descr>Lab CA</descr><crt>' . $pem('CERTIFICATE') . '</crt></ca>'
	. '<cert><refid>srv1</refid><descr>Server</descr><caref>ca1</caref><crt>' . $pem('CERTIFICATE') . '</crt><prv>' . $pem('PRIVATE KEY') . '</prv></cert>'
	. '<cert><refid>nokey</refid><descr>No key</descr><crt>' . $pem('CERTIFICATE') . '</crt></cert>';
$base = '<system><hostname>fw-a</hostname><domain>lab.example</domain></system><interfaces><lan><enable/><if>em0</if><ipaddrv6>2001:db8:1::1</ipaddrv6>'
	. '<subnetv6>64</subnetv6></lan></interfaces><dhcpdv6><lan><enable/><range><from>2001:db8:1::10</from><to>2001:db8:1::20</to></range></lan></dhcpdv6>' . $pki;
$doc = static fn(string $kea6 = '') => ConfigurationDocument::parse('<freesense format="2.0">' . $base . $kea6 . '</freesense>');
$values = static fn(array $over = []): array => $over + ['revision' => '', 'dnsRegistration' => false, 'earlyDnsRegistration' => false, 'logLevel' => 'WARN',
	'customKeaConfig' => '', 'ha_enable' => true, 'ha_role' => 'primary', 'ha_localname' => 'fw-a', 'ha_localip' => '192.0.2.1', 'ha_localport' => '',
	'ha_remotename' => 'fw-b', 'ha_remoteip' => '192.0.2.2', 'ha_remoteport' => '', 'ha_heartbeatdelay' => '', 'ha_maxresponsedelay' => '',
	'ha_maxackdelay' => '', 'ha_maxunackedclients' => '', 'ha_maxrejectedleaseupdates' => '', 'ha_tls' => false, 'ha_scertref' => '',
	'ha_mutualtls' => false, 'ha_ccertref' => ''];

// Validation by field (errors name the ha_ form field).
foreach ([['ha_localip', ['ha_localip' => 'not-an-ip']], ['ha_remoteip', ['ha_remoteip' => '192.0.2.1']], ['ha_remotename', ['ha_remotename' => 'fw-a']],
	['ha_role', ['ha_role' => 'backup']], ['ha_localport', ['ha_localport' => '70000']], ['ha_scertref', ['ha_tls' => true, 'ha_scertref' => 'nokey']],
	['ha_ccertref', ['ha_tls' => true, 'ha_scertref' => 'srv1', 'ha_mutualtls' => true, 'ha_ccertref' => 'missing']]] as [$field, $over]) {
	$d = $doc();
	try {
		Dhcp6GlobalSettings::replace($d, $values(['revision' => Dhcp6GlobalSettings::read($d)['revision']] + $over));
		throw new LogicException("Accepted an invalid $field.");
	} catch (InvalidField $error) {
		haCheck($error->field === $field, "Expected $field, got {$error->field}");
	}
}

// Storage with the pinned names, then the hook.
$d = $doc();
$read = Dhcp6GlobalSettings::replace($d, $values(['revision' => Dhcp6GlobalSettings::read($d)['revision'], 'ha_tls' => true, 'ha_scertref' => 'srv1',
	'ha_mutualtls' => true, 'ha_ccertref' => 'srv1', 'ha_heartbeatdelay' => '5000']));
haCheck($read['ha_enable'] === true && $read['ha_remoteip'] === '192.0.2.2', 'The HA fields read back.');
foreach (['<ha><enable/>', '<role>primary</role>', '<localip>192.0.2.1</localip>', '<remotename>fw-b</remotename>', '<tls/>', '<scertref>srv1</scertref>',
	'<mutualtls/>', '<heartbeatdelay>5000</heartbeatdelay>'] as $part) {
	haCheck(str_contains($d->saveXML(), $part), "Missing pinned element $part");
}
$prefix = new Dhcp6Prefix('lan', 'em0', '2001:db8:1::1', 64, false);
$server = Dhcp6Server::fromDocument($d, ['lan' => $prefix]);
$kea = json_decode($server->render('/var/db/freesense-kea6'), true, flags: JSON_THROW_ON_ERROR)['Dhcp6'];
$hook = $kea['hooks-libraries'][2] ?? null;
haCheck(($hook['library'] ?? null) === 'libdhcp_ha.so', 'The HA hook is loaded after lease_cmds and run_script.');
$ha = $hook['parameters']['high-availability'][0];
haCheck($ha['mode'] === 'hot-standby' && $ha['this-server-name'] === 'fw-a' && $ha['restrict-commands'] === true
	&& $ha['peers'][0] === ['name' => 'fw-a', 'role' => 'primary', 'url' => 'https://192.0.2.1:8766/', 'auto-failover' => true]
	&& $ha['peers'][1]['role'] === 'standby' && $ha['peers'][1]['url'] === 'https://192.0.2.2:8766/'
	&& $ha['peers'][1]['cert-file'] === '/var/db/freesense-kea6/ha6_ccert.crt' && $ha['require-client-certs'] === true
	&& $ha['trust-anchor'] === '/var/db/freesense-kea6/ha6_ca.pem' && $ha['heartbeat-delay'] === 5000 && $ha['max-response-delay'] === 60000
	&& $ha['max-ack-delay'] === 60000 && $ha['max-unacked-clients'] === 0 && $ha['max-rejected-lease-updates'] === 10, 'Pinned HA hook parameters.');
haCheck(array_keys($server->haFiles) === ['ha6_ca.pem', 'ha6_scert.crt', 'ha6_scert.key', 'ha6_ccert.crt', 'ha6_ccert.key']
	&& str_contains($server->haFiles['ha6_scert.key'], 'PRIVATE KEY') && !str_contains($server->render('/var/db/freesense-kea6'), 'PRIVATE KEY'),
	'TLS material goes to private files, never into the Kea JSON.');

// IPv6 peers are bracketed; a standby node names the primary peer; a disabled HA loads no hook.
$d6 = $doc('<kea6><ha><enable/><role>standby</role><localip>2001:db8::a</localip><remoteip>2001:db8::b</remoteip><remotename>fw-b</remotename></ha></kea6>');
[$hook6] = Ha::hook($d6, '/s');
haCheck($hook6['parameters']['high-availability'][0]['peers'][0]['url'] === 'http://[2001:db8::a]:8766/'
	&& $hook6['parameters']['high-availability'][0]['peers'][1]['role'] === 'primary', 'IPv6 peer URLs and roles.');
[$none, $files] = Ha::hook($doc('<kea6><ha><localip>192.0.2.1</localip></ha></kea6>'), '/s');
haCheck($none === null && $files === [], 'Disabled HA loads no hook.');
echo "Dhcp6HighAvailabilityTest passed\n";
