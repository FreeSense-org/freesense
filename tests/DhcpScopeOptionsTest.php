<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Dhcp\GlobalSettings;
use FreeSense\Dhcp\KeaProcess;
use FreeSense\Dhcp\ScopeSettings;
use FreeSense\Dhcp\ServerConfig;
use FreeSense\Dhcp\StaticArp;
use FreeSense\Dhcp\StaticMappings;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$check = static function (bool $ok, string $what): void {
	if (!$ok) {
		throw new RuntimeException($what);
	}
};
$refused = static function (Closure $run, string $what): void {
	try {
		$run();
	} catch (InvalidArgumentException | DomainException) {
		return;
	}
	throw new RuntimeException($what);
};
$document = static fn(string $dhcpd = ''): DOMDocument => ConfigurationDocument::parse('<freesense format="2.0"><system><domain>home.arpa</domain></system>'
	. '<interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>' . $dhcpd . '</freesense>');
$render = static fn(DOMDocument $doc): array => json_decode(ServerConfig::fromSaved($doc)->render('/var/db/freesense-dhcp4/leases.csv'), true)['Dhcp4'];

$doc = $document('<kea><loglevel>INFO</loglevel></kea><dhcpd><lan><enable/><range><from>192.0.2.10</from><to>192.0.2.20</to></range>'
	. '<denyunknown>enabled</denyunknown><ignoreclientuids/><mac_deny>00:11:22,AA-BB</mac_deny><winsserver>192.0.2.5</winsserver><domain>lan.test</domain>'
	. '<domainsearchlist>lan.test;other.test</domainsearchlist><ntpserver>192.0.2.6</ntpserver><tftp>boot.lan.test</tftp>'
	. '<ldap>ldap://dir.lan.test/dc=lan,dc=test</ldap><netboot/><nextserver>192.0.2.7</nextserver><filename>pxelinux.0</filename><filename64>ipxe.efi</filename64>'
	. '<rootpath>iscsi:target</rootpath><pool><range><from>192.0.2.30</from><to>192.0.2.40</to></range><descr>Guests</descr><gateway>192.0.2.2</gateway>'
	. '<mac_allow>de:ad</mac_allow></pool><staticmap><id>' . str_repeat('a', 32) . '</id><mac>02:00:00:00:00:01</mac><address>192.0.2.50</address>'
	. '<dnsserver>192.0.2.53</dnsserver><netboot/><filename>own.efi</filename><arp_table_static_entry/></staticmap></lan></dhcpd>');
$config = $render($doc);
$subnet = $config['subnet4'][0];
$options = array_column($subnet['option-data'], 'data', 'name');
$check($options['domain-name'] === 'lan.test' && $options['domain-search'] === 'lan.test, other.test' && $options['netbios-node-type'] === '8'
	&& $options['ntp-servers'] === '192.0.2.6' && $options['root-path'] === 'iscsi:target', 'Interface options.');
$check($subnet['match-client-id'] === false && $subnet['next-server'] === '192.0.2.7' && $subnet['reservations-global'] === true, 'Subnet behaviour.');
$check(count($subnet['pools']) === 2 && array_column($subnet['pools'][1]['option-data'], 'data', 'name')['routers'] === '192.0.2.2', 'Additional pool.');
$classes = array_column($config['client-classes'], 'test', 'name');
$check(str_contains($classes['pool_lan_0'], "not (") && str_ends_with($classes['pool_lan_0'], "member('KNOWN')")
	&& str_contains($classes['pool_lan_1'], "== 'dead'") && $classes['boot_64_lan'] !== '' && str_starts_with($classes['boot_legacy_lan'], 'not member'), 'Pool and boot classes.');
$check($config['option-def'][0]['code'] === 95 && $config['loggers'][0]['severity'] === 'INFO' && $config['reservations'] === [['hw-address' => '02:00:00:00:00:01']],
	'LDAP definition, log level and global known clients.');
$check($subnet['reservations'][0]['boot-file-name'] === 'own.efi' && $subnet['reservations'][0]['option-data'][0]['data'] === '192.0.2.53', 'Mapping options.');
KeaProcess::confirm($config, $config);
$changed = $config;
$changed['subnet4'][0]['pools'][1]['pool'] = '192.0.2.30-192.0.2.41';
$refused(function () use ($config, $changed): void {
	try {
		KeaProcess::confirm($config, $changed);
	} catch (RuntimeException $error) {
		throw new DomainException($error->getMessage());
	}
}, 'A different pool readback is refused.');

// Static ARP: only what is listed, then taken back.
$ran = [];
$record = tempnam(sys_get_temp_dir(), 'arp');
unlink($record);
$arp = new StaticArp($record, static function (array $command) use (&$ran): int {
	$ran[] = implode(' ', $command);
	return 0;
});
$check($arp->apply($doc) === [] && $ran === ['/usr/sbin/arp -S 192.0.2.50 02:00:00:00:00:01'], 'A listed entry: ' . implode(';', $ran));
$ran = [];
$check($arp->apply($document()) === [] && $ran === ['/usr/sbin/arp -d 192.0.2.50'], 'The removed entry is taken back.');
unlink($record);

// Editing: pools, preserved options, the custom configuration privilege.
$base = ['revision' => '', 'enabled' => true, 'from' => '192.0.2.10', 'to' => '192.0.2.20', 'routerMode' => 'auto', 'defaultLease' => 60, 'maxLease' => 90];
$revision = static fn(): string => ScopeSettings::draft($doc, 'lan')['revision'];
ScopeSettings::replace($doc, 'lan', ['revision' => $revision()] + $base);
$check(ScopeSettings::fromDocument($doc, 'lan')->options['domain'] === 'lan.test' && count(ScopeSettings::fromDocument($doc, 'lan')->pools) === 1,
	'Omitted options and the pools stay.');
$refused(fn() => ScopeSettings::replace($doc, 'lan', ['revision' => $revision(), 'customKeaConfig' => '{"user-context":{}}'] + $base), 'Custom JSON needs its privilege.');
$refused(fn() => ScopeSettings::replace($doc, 'lan', ['revision' => $revision(), 'customKeaConfig' => '{"hooks-libraries":[]}'] + $base, true), 'Owned keys stay owned.');
ScopeSettings::replace($doc, 'lan', ['revision' => $revision(), 'customKeaConfig' => '{"user-context":{"a":1}}'] + $base, true);
$check($render($doc)['subnet4'][0]['user-context'] === ['a' => 1], 'The custom configuration is merged.');
$refused(fn() => ScopeSettings::changePool($doc, 'lan', $revision(), null, ['from' => '192.0.2.15', 'to' => '192.0.2.25']), 'Overlapping pools.');
ScopeSettings::changePool($doc, 'lan', $revision(), null, ['from' => '192.0.2.60', 'to' => '192.0.2.70', 'denyUnknown' => 'class']);
$check(count(ScopeSettings::fromDocument($doc, 'lan')->pools) === 2, 'Pool added.');
ScopeSettings::changePool($doc, 'lan', $revision(), 1, null);
$check(count(ScopeSettings::fromDocument($doc, 'lan')->pools) === 1, 'Pool removed.');
$refused(fn() => StaticMappings::change($doc, 'lan', $revision(), null, ['mac' => '02:00:00:00:00:02', 'address' => '192.0.2.35']), 'Not inside an additional pool.');
$refused(fn() => StaticMappings::change($doc, 'lan', $revision(), null, ['mac' => '02:00:00:00:00:02', 'staticArpEntry' => true]), 'ARP entry needs an address.');

// Server settings.
$values = ['revision' => GlobalSettings::read($doc)['revision'], 'dnsRegistration' => true, 'logLevel' => 'DEBUG', 'customKeaConfig' => '{"authoritative":true}'];
$refused(fn() => GlobalSettings::replace($doc, $values, false), 'Global custom JSON needs its privilege.');
GlobalSettings::replace($doc, $values, true);
$check($render($doc)['authoritative'] === true && GlobalSettings::read($doc)['dnsRegistration'], 'Server settings.');

// The Settings page has one Save: early DNS registration travels with the server settings and keeps its own element.
$directory = sys_get_temp_dir() . '/fs-dhcp-settings-' . bin2hex(random_bytes(6));
mkdir($directory, 0700);
$store = new FreeSense\Config\ConfigurationStore($directory);
$store->save((string)$document()->saveXML());
$form = new FreeSense\Http\Dhcp\DhcpSettingsForm();
$check(isset($form->schema()['fields']['earlyDnsRegistration']), 'The setting is a field of the page.');
$grant = static fn(DOMDocument $d): mixed => null;
$send = static fn(array $more): array => $form->execute($store, $more + ['revision' => GlobalSettings::read($store->document())['revision'],
	'dnsRegistration' => false, 'logLevel' => 'WARN', 'customKeaConfig' => ''], $grant);
$early = static fn(): bool => FreeSense\Dns\DhcpRegistration::global($store->document())['enabled'];
$check($send(['earlyDnsRegistration' => true])['earlyDnsRegistration'] === true && $early(), 'Early registration on.');
$send([]);
$check($early(), 'A client without the field keeps it.');
$check($send(['earlyDnsRegistration' => false])['earlyDnsRegistration'] === false && !$early(), 'Early registration off.');
array_map(unlink(...), glob("$directory/*") ?: []);
@rmdir($directory);

echo "DHCPv4 scope options, pools, static ARP and server settings passed.\n";
