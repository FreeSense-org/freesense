<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Services > DHCPv6 Server writers on a pinned-format fixture: validation, in-place edits that keep router advertisement and ISC
 * fields, pools, static mappings, the settings record, and byte-identical unrelated sections. Also the HTTP command schemas. */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Dhcp\Dhcp6GlobalSettings;
use FreeSense\Dhcp\Dhcp6Settings;
use FreeSense\Http\Dhcp\Dhcp6Form;
use FreeSense\Http\Dhcp\Dhcp6LeaseForm;
use FreeSense\Http\Dhcp\Dhcp6SettingsForm;
use FreeSense\Http\FormInput;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function expect6(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

function refused6(string $field, Closure $run): void {
	try {
		$run();
	} catch (InvalidField $error) {
		if ($error->field !== $field) {
			throw new RuntimeException("Expected a $field error, got {$error->field}: {$error->getMessage()}");
		}
		return;
	}
	throw new RuntimeException("Accepted an invalid $field.");
}

$unrelated =
	'<filter><rule><type>pass</type><descr>keep  me</descr></rule></filter><unbound><enable/><hosts><host>x</host><domain>e.example</domain><ip>192.0.2.9</ip></hosts></unbound>';
$xml = '<freesense format="2.0"><system><domain>home.example</domain></system><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet>'
	. '<ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan><opt1><enable/><if>em2</if><ipaddrv6>track6</ipaddrv6>'
	. '<track6-interface>wan</track6-interface></opt1><wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr></wan></interfaces>'
	. '<dhcpdv6><lan><ramode>managed</ramode><rapriority>high</rapriority><ddnsdomainkey>secretfixture</ddnsdomainkey>'
	. '<range><from>2001:db8:1::10</from><to>2001:db8:1::20</to></range><staticmap><duid>00:01:02:03</duid><ipaddrv6>2001:db8:1::99</ipaddrv6>'
	. '<hostname>pc</hostname><filename>boot.efi</filename></staticmap></lan></dhcpdv6>' . $unrelated . '</freesense>';
$doc = ConfigurationDocument::parse($xml);
$snapshot = Dhcp6Settings::snapshot($doc, 'lan');
expect6($snapshot['values']['rangeFrom'] === '2001:db8:1::10' && $snapshot['mappings'][0]['duid'] === '00:01:02:03' && $snapshot['prefix'] === '2001:db8:1::/64',
	'The snapshot reads pinned fields.');
$values = static fn(array $over = []): array => $over + ['enabled' => true, 'denyUnknown' => 'disabled', 'dnsRegistration' => 'default',
	'earlyDnsRegistration' => 'default', 'rangeFrom' => '2001:db8:1::100', 'rangeTo' => '2001:db8:1::1ff', 'pdPrefix' => '', 'pdPrefixLength' => null,
	'pdDelegatedLength' => null, 'dnsEnabled' => true, 'dns' => [], 'domain' => '', 'domainSearchList' => '', 'defaultLease' => null, 'maxLease' => null,
	'ntp' => [], 'netboot' => false, 'bootfileUrl' => '', 'customKeaConfig' => ''];

// Validation by field.
$rev = $snapshot['revision'];
refused6('rangeFrom', fn() => Dhcp6Settings::saveInterface(ConfigurationDocument::parse($xml), 'lan', $rev,
	$values(['rangeFrom' => '2001:db8:2::1', 'rangeTo' => '2001:db8:2::9'])));
refused6('rangeTo', fn() => Dhcp6Settings::saveInterface(ConfigurationDocument::parse($xml), 'lan', $rev, $values(['rangeFrom' => '2001:db8:1::9', 'rangeTo' => '2001:db8:1::1'])));
refused6('rangeFrom', fn() => Dhcp6Settings::saveInterface(ConfigurationDocument::parse($xml), 'lan', $rev,
	$values(['rangeFrom' => '2001:db8:1::90', 'rangeTo' => '2001:db8:1::a0'])));
refused6('maxLease', fn() => Dhcp6Settings::saveInterface(ConfigurationDocument::parse($xml), 'lan', $rev, $values(['defaultLease' => 600, 'maxLease' => 300])));
refused6('defaultLease', fn() => Dhcp6Settings::saveInterface(ConfigurationDocument::parse($xml), 'lan', $rev, $values(['defaultLease' => 30])));
refused6('pdDelegatedLength', fn() => Dhcp6Settings::saveInterface(ConfigurationDocument::parse($xml), 'lan', $rev,
	$values(['pdPrefix' => '2001:db8:100::', 'pdPrefixLength' => 56, 'pdDelegatedLength' => 48])));
refused6('pdPrefix', fn() => Dhcp6Settings::saveInterface(ConfigurationDocument::parse($xml), 'lan', $rev,
	$values(['pdPrefix' => '2001:db8:100::1', 'pdPrefixLength' => 48, 'pdDelegatedLength' => 56])));
refused6('dns', fn() => Dhcp6Settings::saveInterface(ConfigurationDocument::parse($xml), 'lan', $rev, $values(['dns' => ['192.0.2.53']])));
refused6('domainSearchList', fn() => Dhcp6Settings::saveInterface(ConfigurationDocument::parse($xml), 'lan', $rev, $values(['domainSearchList' => 'ok.example;bad_domain!'])));
refused6('customKeaConfig', fn() => Dhcp6Settings::saveInterface(ConfigurationDocument::parse($xml), 'lan', $rev, $values(['customKeaConfig' => '{"lease-database": {}}'])));
refused6('rangeFrom', fn() => Dhcp6Settings::saveInterface(ConfigurationDocument::parse($xml), 'lan', $rev, $values(['rangeFrom' => '', 'rangeTo' => ''])));
refused6('interface', fn() => Dhcp6Settings::saveInterface(ConfigurationDocument::parse($xml), 'wan', $rev, $values()));
try {
	Dhcp6Settings::saveInterface(ConfigurationDocument::parse($xml), 'lan', str_repeat('0', 64), $values());
	throw new RuntimeException('A stale revision was accepted.');
} catch (DomainException) {
}
$relayDoc = ConfigurationDocument::parse(str_replace('</dhcpdv6>', '</dhcpdv6><dhcrelay6><enable/><interface>lan</interface><server>2001:db8::5</server></dhcrelay6>', $xml));
refused6('enabled', fn() => Dhcp6Settings::saveInterface($relayDoc, 'lan', Dhcp6Settings::revision($relayDoc, 'lan'), $values()));

// A valid save keeps ramode, rapriority, the ISC DDNS key and unrelated sections exactly.
$saved = ConfigurationDocument::parse($xml);
$beforeUnrelated = $saved->saveXML($saved->getElementsByTagName('filter')->item(0)) . $saved->saveXML($saved->getElementsByTagName('unbound')->item(0));
Dhcp6Settings::saveInterface($saved, 'lan', $rev, $values(['pdPrefix' => '2001:db8:100::', 'pdPrefixLength' => 48, 'pdDelegatedLength' => 56,
	'dns' => ['2001:db8::53'], 'defaultLease' => 3600, 'maxLease' => 7200, 'denyUnknown' => 'enabled']));
$record = $saved->saveXML($saved->getElementsByTagName('dhcpdv6')->item(0));
expect6(
	str_starts_with($record,
	'<dhcpdv6><lan><ramode>managed</ramode><rapriority>high</rapriority><ddnsdomainkey>secretfixture</ddnsdomainkey><range><from>2001:db8:1::100</from>'),
	'Existing fields keep their position and router advertisement fields stay: ' . $record);
foreach (['<enable/>', '<pdprefix>2001:db8:100::</pdprefix>', '<pdprefixlen>48</pdprefixlen>', '<pddellen>56</pddellen>', '<dhcp6c-dns>enabled</dhcp6c-dns>',
	'<defaultleasetime>3600</defaultleasetime>', '<maxleasetime>7200</maxleasetime>', '<dnsserver>2001:db8::53</dnsserver>', '<denyunknown>enabled</denyunknown>',
	'<filename>boot.efi</filename>'] as $part) {
	expect6(str_contains($record, $part), "The saved record lacks $part: $record");
}
expect6($saved->saveXML($saved->getElementsByTagName('filter')->item(0)) . $saved->saveXML($saved->getElementsByTagName('unbound')->item(0)) === $beforeUnrelated,
	'Unrelated sections changed.');

// Pools: overlap with the primary and other pools, then add, edit and remove.
$rev = Dhcp6Settings::revision($saved, 'lan');
$pool = static fn(array $over = []): array => $over + ['rangeFrom' => '2001:db8:1::300', 'rangeTo' => '2001:db8:1::3ff', 'denyUnknown' => 'disabled',
	'domain' => 'pool.example', 'domainSearchList' => '', 'dns' => [], 'ntp' => [], 'netboot' => false, 'bootfileUrl' => '', 'customKeaConfig' => '', 'description' => 'Pool A'];
refused6('rangeFrom', fn() => Dhcp6Settings::changePool(ConfigurationDocument::parse($saved->saveXML()), 'lan', $rev, null, $pool(['rangeFrom' => '2001:db8:1::150'])));
$after = Dhcp6Settings::changePool($saved, 'lan', $rev, null, $pool());
expect6(count($after['pools']) === 1 && $after['pools'][0]['description'] === 'Pool A', 'A pool was added.');
refused6('rangeFrom', fn() => Dhcp6Settings::changePool(ConfigurationDocument::parse($saved->saveXML()), 'lan', $after['revision'], null,
	$pool(['rangeFrom' => '2001:db8:1::380', 'rangeTo' => '2001:db8:1::480'])));
$after = Dhcp6Settings::changePool($saved, 'lan', $after['revision'], 0, $pool(['description' => 'Pool B']));
expect6($after['pools'][0]['description'] === 'Pool B', 'A pool was edited in place.');

// Static mappings: duplicates, address checks, tracked suffixes, add, edit and remove.
$map = static fn(array $over = []): array => $over + ['duid' => '00:01:00:01:aa:bb:cc:dd', 'address' => '2001:db8:1::77', 'pdPrefix' => '', 'hostname' => 'printer',
	'description' => 'Printer', 'earlyDnsRegistration' => 'default', 'customKeaConfig' => ''];
$fresh = fn(): DOMDocument => ConfigurationDocument::parse($saved->saveXML());
refused6('duid', fn() => Dhcp6Settings::changeMapping($fresh(), 'lan', $after['revision'], null, $map(['duid' => '00:01:02:03'])));
refused6('duid', fn() => Dhcp6Settings::changeMapping($fresh(), 'lan', $after['revision'], null, $map(['duid' => 'not-a-duid'])));
refused6('duid', fn() => Dhcp6Settings::changeMapping($fresh(), 'lan', $after['revision'], null, $map(['hostname' => 'pc'])));
refused6('address', fn() => Dhcp6Settings::changeMapping($fresh(), 'lan', $after['revision'], null, $map(['address' => '2001:db8:1::150'])));
refused6('address', fn() => Dhcp6Settings::changeMapping($fresh(), 'lan', $after['revision'], null, $map(['address' => '2001:db8:9::1'])));
refused6('pdPrefix', fn() => Dhcp6Settings::changeMapping($fresh(), 'lan', $after['revision'], null, $map(['pdPrefix' => '2001:db8:100:1::1/64'])));
$added = Dhcp6Settings::changeMapping($saved, 'lan', $after['revision'], null, $map(['duid' => '00-01-00-01-AA-BB-CC-EE']));
expect6($added['id'] === 1 && $added['mappings'][1]['duid'] === '00:01:00:01:aa:bb:cc:ee', 'A mapping was added with a normalised DUID.');
$edited = Dhcp6Settings::changeMapping($saved, 'lan', $added['revision'], 0, $map(['duid' => '00:01:02:03', 'address' => '2001:db8:1::99', 'hostname' => 'pc2']));
expect6($edited['mappings'][0]['hostname'] === 'pc2' && str_contains($saved->saveXML(), '<filename>boot.efi</filename>'), 'Editing a mapping keeps ISC fields.');
$tracked = ConfigurationDocument::parse($xml);
refused6('address', fn() => Dhcp6Settings::changeMapping($tracked, 'opt1', Dhcp6Settings::revision($tracked, 'opt1'), null, $map(['address' => '2001:db8:1::5'])));
$t = Dhcp6Settings::changeMapping($tracked, 'opt1', Dhcp6Settings::revision($tracked, 'opt1'), null, $map(['address' => '::5']));
expect6($t['mappings'][0]['address'] === '::5' && $t['mode'] === 'track6', 'A tracked interface stores suffix addresses.');
$removed = Dhcp6Settings::changeMapping($saved, 'lan', $edited['revision'], 1, null);
expect6(count($removed['mappings']) === 1, 'A mapping was removed.');
$removed = Dhcp6Settings::changePool($saved, 'lan', $removed['revision'], 0, null);
expect6($removed['pools'] === [], 'A pool was removed.');

// Settings record.
$global = Dhcp6GlobalSettings::read($saved);
refused6('logLevel', fn() => Dhcp6GlobalSettings::replace($saved, ['revision' => $global['revision'], 'dnsRegistration' => true, 'earlyDnsRegistration' => false,
	'logLevel' => 'LOUD', 'customKeaConfig' => '']));
$global = Dhcp6GlobalSettings::replace($saved, ['revision' => $global['revision'], 'dnsRegistration' => true, 'earlyDnsRegistration' => true,
	'logLevel' => 'DEBUG', 'customKeaConfig' => '{"renew-timer": 100}']);
expect6($global['dnsRegistration'] && $global['logLevel'] === 'DEBUG' && $global['customKeaConfig'] === '{"renew-timer": 100}'
	&& str_contains($saved->saveXML(), '<kea6><dnsreg/><earlydnsreg/><loglevel>DEBUG</loglevel>'), 'The kea6 settings use the pinned names.');

// Command schemas are valid registry descriptors.
foreach ([...Dhcp6Form::cases(), ...Dhcp6SettingsForm::cases(), ...Dhcp6LeaseForm::cases()] as $form) {
	$schema = $form->schema($saved);
	expect6(FormInput::limits($schema)[0] > 0 && str_starts_with($form->path(), '/api/v1/'), 'Invalid schema for ' . $form->value);
	$form->schema();
}
echo "Dhcp6SettingsTest passed\n";
