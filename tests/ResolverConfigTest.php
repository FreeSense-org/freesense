<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Dns\ResolverConfig;
use FreeSense\Dns\DomainOverrideCatalog;
use FreeSense\Network\Interfaces\InterfaceSnapshot;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
$lan = '<interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>';
$snapshot = IfconfigFixture::snapshot("em0: flags=8843<UP,BROADCAST,RUNNING> mtu 1500\n\tinet 192.0.2.1/24\n");
$compile = fn(string $section, ?string $ports = null) => ResolverConfig::fromDocument(
	ConfigurationDocument::parse('<freesense format="2.0">' . ($ports ?? $lan) . $section . '</freesense>'), $snapshot);
$rr = '<hosts><host>Appliance</host><domain>Example.Test</domain><ip>203.0.113.5</ip></hosts>';
$active = '<enable/><active_interface>lo0,lan</active_interface>';
$config = $compile("<unbound>$active$rr</unbound>");
$text = $config->render('/var/run/freesense-resolver');
// DNS rebinding protection: on by default with domain overrides excepted, off with "Disable DNS Rebinding Checks".
$override = '<domainoverrides><domain>corp.example</domain><ip>192.0.2.6</ip></domainoverrides>';
$guarded = $compile("<unbound><enable/>$override</unbound>")->render('/var/run/freesense-resolver');
foreach (['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '127.0.0.0/8', '::ffff:c0a8:0/112', 'fd00::/8', 'fe80::/10'] as $range) {
	if (!str_contains($guarded, "  private-address: $range\n")) {
		throw new RuntimeException("DNS rebinding protection misses $range.");
	}
}
if (!str_contains($guarded, "  private-domain: \"corp.example.\"\n") || substr_count($guarded, 'private-domain:') !== 1
	|| strpos($guarded, 'private-address:') > strpos($guarded, 'forward-zone:')) {
	throw new RuntimeException('A domain override must be excepted from DNS rebinding protection.');
}
$unguarded = $compile("<system><webgui><nodnsrebindcheck/></webgui></system><unbound><enable/>$override</unbound>")->render('/var/run/freesense-resolver');
if (str_contains($unguarded, 'private-address') || str_contains($unguarded, 'private-domain')) {
	throw new RuntimeException('Disable DNS Rebinding Checks is not honoured.');
}
// Messages reach the system log as "unbound"; Log Level sets the verbosity and defaults to 1.
if (!str_contains($text, "  use-syslog: yes\n  log-identity: \"unbound\"\n") || str_contains($text, 'logfile') || !str_contains($text, "  verbosity: 1\n")
	|| !str_contains($compile('<unbound><enable/><log_verbosity>3</log_verbosity></unbound>')->render('/var/run/freesense-resolver'), "  verbosity: 3\n")) {
	throw new RuntimeException('The resolver log settings are not applied.');
}
$local = dirname(__DIR__) . '/src/usr/local/etc/';
if (!str_contains((string)file_get_contents($local . 'syslog.d/freesense-resolver.conf'), "!unbound\n*.*\t/var/log/resolver.log\n!*\n")
	|| !str_contains((string)file_get_contents($local . 'newsyslog.conf.d/freesense-resolver.conf'), '/var/log/resolver.log')) {
	throw new RuntimeException('The resolver log has no destination or rotation.');
}
$levels = ConfigurationDocument::parse('<freesense format="2.0"><unbound><enable/><log_verbosity>2</log_verbosity></unbound></freesense>');
$saved = \FreeSense\Dns\ResolverOptions::snapshot($levels);
if ($saved['log_verbosity'] !== '2' || \FreeSense\Dns\ResolverOptions::replace($levels, ['revision' => $saved['revision'], 'log_verbosity' => '1'])['log_verbosity'] !== '1'
	|| str_contains($levels->saveXML(), 'log_verbosity')) {
	throw new RuntimeException('Log Level does not round-trip in the pinned element.');
}
foreach (['interface: 127.0.0.1', 'interface: 192.0.2.1', 'access-control: 192.0.2.0/24 allow',
	'access-control: 0.0.0.0/0 refuse', 'local-data: "appliance.example.test. A 203.0.113.5"',
	'local-data-ptr: "203.0.113.5 appliance.example.test."'] as $line) {
	if (!str_contains($text, $line . "\n")) {
		throw new RuntimeException('Missing expected resolver directive.');
	}
}
if ($compile('') !== null || $compile('<unbound/>') !== null || $compile('<unbound><enable/></unbound>')->listeners !== []) {
	throw new RuntimeException('Fresh defaults must keep the resolver disabled or explicitly loopback-only.');
}
// Without forwarders the resolver recurses from the root servers, as the 1.2 default (DNS Query Forwarding off) did.
if (str_contains($text, 'local-zone: "."') || str_contains($text, 'forward-zone:')) {
	throw new RuntimeException('Without forwarders the resolver must resolve other names itself.');
}
$forward = $compile('<unbound><enable/><forwarder>192.0.2.2</forwarder></unbound>')->render('/var/run/freesense-resolver');
if (!str_contains($forward, 'forward-addr: 192.0.2.2') || !str_contains($forward, 'forward-first: no') || str_contains($forward, 'local-zone: "." static')) {
	throw new RuntimeException('Explicit upstream configuration did not select forwarding.');
}
$dual = '<hosts><host></host><domain>office.test</domain><ip>192.0.2.7,2001:db8::7,2001:db8:0::7</ip>'
	. '<aliases><item><host>printer</host><domain>office.test</domain></item></aliases></hosts>';
$dualText = $compile("<unbound><enable/>$dual</unbound>")->render('/var/run/freesense-resolver');
foreach (['office.test', 'printer.office.test'] as $name) {
	foreach (['A 192.0.2.7', 'AAAA 2001:db8::7'] as $record) {
		if (substr_count($dualText, "local-data: \"$name. $record\"") !== 1) {
			throw new RuntimeException('Expected one canonical record for each address and name.');
		}
	}
}
if (substr_count($dualText, 'local-data-ptr:') !== 2 || str_contains($dualText, ' printer.office.test.')) {
	throw new RuntimeException('Reverse records must identify the primary name.');
}
$v6 = $compile('<unbound><enable/><forwarder>2001:0db8::53</forwarder></unbound>')->render('/var/run/freesense-resolver');
if (!str_contains($v6, 'forward-addr: 2001:db8::53') || !str_contains($v6, 'do-ip6: yes') || str_contains($v6, 'interface: ::')) {
	throw new RuntimeException('Expected canonical IPv6 upstream transport with the selected IPv4 client listener.');
}
$v6Interfaces = str_replace('</lan></interfaces>', '<ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan>'
	. '<wan><enable/><if>em1</if><ipaddrv6>2001:db8:2::1</ipaddrv6><subnetv6>64</subnetv6>'
	. '<upstream6>2001:db8:2::2</upstream6></wan></interfaces><routing6><enable/></routing6>', $lan);
$observed = "lo0: flags=8049<UP,LOOPBACK,RUNNING> mtu 16384\n\tinet6 ::1/128\n"
	. "em0: flags=8843<UP,BROADCAST,RUNNING> mtu 1500\n\tinet 192.0.2.1/24\n\tinet6 2001:db8:1::1/64";
$dualConfig = ConfigurationDocument::parse('<freesense format="2.0">' . $v6Interfaces . "<unbound>$active</unbound></freesense>");
foreach (['tentative','deprecated','detached','duplicated','autoconf','temporary'] as $flag) {
	try {
		ResolverConfig::fromDocument($dualConfig, IfconfigFixture::snapshot("$observed $flag\n"));
		throw new LogicException('Resolver accepted an unusable static IPv6 listener.');
	} catch (RuntimeException) {}
}
$listener = ResolverConfig::fromDocument($dualConfig, IfconfigFixture::snapshot("$observed\n"))->render('/var/run/freesense-resolver');
foreach (['interface: ::1','interface: 2001:db8:1::1','access-control: 2001:db8:1::/64 allow','access-control: ::/0 refuse'] as $directive) {
	if (!str_contains($listener, $directive . "\n")) throw new RuntimeException('Missing IPv6 listener or client ACL.');
}
$zone = static fn(string $name, string $ip): string => "<domainoverrides><domain>$name</domain><ip>$ip</ip></domainoverrides>";
$overrides = $zone('Private.test.', '192.0.2.2') . $zone('PRIVATE.test', '192.0.2.3@5454');
$split = $compile("<unbound><enable/>$overrides</unbound>")->render('/var/run/freesense-resolver');
if (substr_count($split, 'forward-zone:') !== 1 || !str_contains($split, 'name: "private.test"')
	|| !str_contains($split, 'forward-addr: 192.0.2.3@5454') || str_contains($split, 'local-zone: "."')) {
	throw new RuntimeException('Split DNS must group a suffix and resolve other names recursively.');
}
$tls = str_replace('</domainoverrides>', '<forward_tls_upstream/><tls_hostname>Resolver.Example.</tls_hostname></domainoverrides>', $zone('private.test','192.0.2.3@5454'));
$secure = $compile('<unbound><enable/>' . $zone('private.test', '192.0.2.2') . $tls . '</unbound>')->render('/var/run/freesense-resolver');
foreach (['tls-system-cert: yes','forward-tls-upstream: yes','forward-addr: 192.0.2.2@853','forward-addr: 192.0.2.3@5454#resolver.example'] as $directive) {
	if (!str_contains($secure, $directive . "\n")) throw new RuntimeException('Missing DNS over TLS directive.');
}
foreach ([$tls . $zone('private.test', '192.0.2.3@5454'), str_replace('Resolver.Example.', 'bad#name', $tls),
	str_replace('192.0.2.3@5454', '192.0.2.1', $tls), $zone('private.test','192.0.2.1@5454'), $zone('.', '192.0.2.2'), $zone('bad..name', '192.0.2.2'),
	$zone('private.test','192.0.2.2@65536'), $zone('private.test','192.0.2.2@53') . $zone('private.test.','192.0.2.2'),
	str_replace('</domainoverrides>', '<tls_hostname>dns.example</tls_hostname></domainoverrides>', $overrides)] as $invalid) {
	try {
		$compile("<unbound><enable/>$invalid</unbound>");
		throw new RuntimeException('Invalid or unsupported forwarding zone accepted.');
	} catch (InvalidArgumentException) {}
}
foreach ([
	["<unbound>$active</unbound>", str_replace('192.0.2.1', '192.0.2.3', $lan)],
	["<unbound>$active</unbound>", str_replace('<subnet>24', '<subnet>23', $lan)],
	['<unbound><enable/><incoming_num_tcp>7</incoming_num_tcp></unbound>', null],
	['<unbound><enable/><msgcachesize>10</msgcachesize><msgcachesize>20</msgcachesize></unbound>', null],
	['<unbound><enable/><enable/></unbound>', null],
	["<unbound>$active$rr$rr</unbound>", null],
	[str_replace('2001:db8::7', '2001:db8::7/64', "<unbound>$dual</unbound>"), null],
	[str_replace('<host>printer</host>', '<host></host>', "<unbound>$dual</unbound>"), null],
	[str_replace('192.0.2.7,', ',', "<unbound>$dual</unbound>"), null],
	[str_replace('<domain>office.test', '<domain>.bad', "<unbound>$dual</unbound>"), null],
	['<unbound><enable/><active_interface>em0</active_interface></unbound>', null],
	['<unbound><enable/><active_interface>lan,lan</active_interface></unbound>', null],
	['<unbound><enable/><custom_options>include: /tmp/x</custom_options></unbound>', null],
	['<unbound><enable/><forwarder>192.0.2.1</forwarder></unbound>', null],
	['<unbound><enable/><forwarder>127.0.0.1</forwarder></unbound>', null],
	['<unbound><enable/><forwarder>fe80::1</forwarder></unbound>', null],
	['<unbound><enable/><forwarder>2001:db8::53</forwarder><forwarder>2001:db8:0::53</forwarder></unbound>', null],
	['<unbound><enable/>' . str_replace('Appliance', "x\ny", $rr) . '</unbound>', null],
] as [$bad, $ports]) {
	try {
		$compile($bad, $ports);
		throw new RuntimeException('Unsupported or unbound resolver setting accepted.');
	} catch (InvalidArgumentException) {
	}
}
$domainDoc = ConfigurationDocument::parse('<freesense format="2.0"><unbound>'
	. $zone('private.test', '192.0.2.2') . $zone('private.test', '192.0.2.2@53') . $tls . '</unbound></freesense>');
$draft = DomainOverrideCatalog::snapshot($domainDoc);
if (!$draft['rows'][0]['zoneTls'] || $draft['rows'][0]['effectivePort'] !== 853 || !$draft['rows'][2]['tls']) {
	throw new RuntimeException('Zone-wide TLS was not projected in catalog.');
}
$before = $domainDoc->saveXML();
try {
	DomainOverrideCatalog::change($domainDoc, $draft['revision'], $draft['rows'][2]['id'], null);
	throw new RuntimeException('Removal left duplicate effective upstream endpoints.');
} catch (InvalidArgumentException) {}
if ($before !== $domainDoc->saveXML()) throw new RuntimeException('Rejected removal mutated the draft.');
try {
	DomainOverrideCatalog::change($domainDoc, $draft['revision'], null,
		['domain'=>'other.test','address'=>'192.0.2.5','tls'=>false,'description'=>'<example & note>'], ['192.0.2.5']);
	throw new RuntimeException('An address owned by the appliance was accepted.');
} catch (InvalidArgumentException) {}
echo "Resolver defaults, host and forwarder validation, explicit bindings and ACLs passed.\n";
