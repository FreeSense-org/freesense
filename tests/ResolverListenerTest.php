<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Dns\ResolverConfig;
use FreeSense\Dns\ResolverCustomOptions;
use FreeSense\Dns\ResolverLog;
use FreeSense\Dns\ResolverOptions;
use FreeSense\Dns\ResolverSettings;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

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

// Custom options: accepted directives are rewritten from tokens; files, code, sockets and smuggled directives are refused.
$lines = ResolverCustomOptions::lines("server:\n  private-domain: \"lab.test\"  local-zone: \"x.test\" static # note\nforward-zone:\n name: \"y.test\" forward-addr: 2001:db8::\n");
$check($lines === ['server:', '  private-domain: "lab.test"', '  local-zone: "x.test" static', 'forward-zone:', '  name: "y.test"', '  forward-addr: 2001:db8::'],
	implode('|', $lines));
foreach (['include: /etc/passwd', 'server: include: "/tmp/x"', 'private-domain: include:', 'private-domain: a include: /x', 'python-script: x.py',
	'module-config: "python iterator"', 'remote-control: control-enable: yes', 'chroot: /', 'username: root', 'interface: 0.0.0.0', 'port: 5353',
	'logfile: /etc/x', 'tls-service-key: /etc/x', 'auth-zone: name: x zonefile: /x', 'rpz: name: x', 'dynlib-file: /x', 'private-domain: "open',
	'forward-zone: include: x', "local-data: \"a\"include: /x", 'verbosity:1 include: x'] as $bad) {
	$refused(fn() => ResolverCustomOptions::lines($bad), "Accepted: $bad");
}

$document = static fn(string $unbound): DOMDocument => ConfigurationDocument::parse('<freesense format="2.0"><system><hostname>fw</hostname><domain>home.arpa</domain></system>'
	. '<interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces><unbound><enable/>'
	. '<active_interface>lan</active_interface>' . $unbound . '</unbound></freesense>');
$snapshot = IfconfigFixture::snapshot("em0: flags=8843<UP,BROADCAST,RUNNING> mtu 1500\n\tinet 192.0.2.1/24\n");
$render = static fn(DOMDocument $doc): string => ResolverConfig::fromDocument($doc, $snapshot)->render('/var/run/freesense-resolver');

$text = $render($document('<port>5353</port><system_domain_local_zone_type>static</system_domain_local_zone_type><qname-minimisation/><use_caps/>'
	. '<sock_queue_timeout>3</sock_queue_timeout><edns_buffer_size>1232</edns_buffer_size><infra_keep_probing>disabled</infra_keep_probing>'
	. '<disable_auto_added_host_entries/><dns64><enable/></dns64><custom_options>' . base64_encode('server: private-domain: "lab.test"') . '</custom_options>'));
foreach (["  port: 5353\n", "  qname-minimisation: yes\n","  use-caps-for-id: yes\n", "  sock-queue-timeout: 3\n",
	"  edns-buffer-size: 1232\n", "  infra-keep-probing: no\n", "  module-config: \"respip dns64 iterator\"\n", "  dns64-prefix: 64:ff9b::/96\n",
	"  response-ip: 64:ff9b::a00:0/104 redirect\n", "  access-control-tag: 192.0.2.1/32 \"dns64\"\n", "server:\n  private-domain: \"lab.test\"\n"] as $line) {
	$check(str_contains($text, $line), "Missing: $line$text");
}
$check(!str_contains($text, 'fw.home.arpa. A'), 'The own host entry is left out on request.');

$check(str_contains($render($document('<system_domain_local_zone_type>static</system_domain_local_zone_type>')), "local-zone: \"home.arpa.\" static"), 'Zone type.');

// SSL/TLS needs a certificate with its key; its files are named in the private directory.
$refused(fn() => ResolverSettings::fromDocument($document('<enablessl/>')), 'TLS without a certificate.');
$refused(fn() => ResolverSettings::fromDocument($document('<port>0</port>')), 'Port zero.');
$refused(fn() => $render($document('<enablessl/><sslcertref>missing</sslcertref>')), 'An unknown certificate.');
$tls = ConfigurationDocument::parse('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>'
	. '<cert><refid>abc123</refid><descr>DNS</descr><crt>' . base64_encode("-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n")
	. '</crt><prv>' . base64_encode("-----BEGIN PRIVATE KEY-----\nAA\n-----END PRIVATE KEY-----\n") . '</prv></cert>'
	. '<unbound><enable/><active_interface>lan</active_interface><enablessl/><sslcertref>abc123</sslcertref></unbound></freesense>');
$text = $render($tls);
$check(str_contains($text, "  interface: 192.0.2.1@853\n") && str_contains($text, 'tls-service-key: "/var/run/freesense-resolver/tls.key"')
	&& !str_contains($text, 'PRIVATE KEY'), $text);

// The General Settings and advanced commands keep what a request omits.
$doc = $document('');
$service = ResolverSettings::fromDocument($doc)->serviceSettings();
$next = ResolverSettings::replaceService($doc, $service['revision'], true, ['lan'], extra: ['port' => '5353', 'zoneType' => 'deny', 'regovpnclients' => true]);
$check($next['port'] === '5353' && $next['zoneType'] === 'deny' && $next['regovpnclients'] === true, 'Listener settings saved.');
$next = ResolverSettings::replaceService($doc, $next['revision'], true, ['lan']);
$check($next['port'] === '5353', 'Omitted listener settings are kept.');
$advanced = ResolverOptions::snapshot($doc);
$saved = ResolverOptions::replace($doc, ['revision' => $advanced['revision'], 'dns64_enable' => true, 'qname-minimisation' => true]);
$check($saved['dns64_enable'] && $saved['qname-minimisation'] && ResolverSettings::fromDocument($doc)->dns64['enable'], 'Advanced settings saved.');
$refused(fn() => ResolverOptions::replace($doc, ['revision' => $saved['revision'], 'dns64_prefix' => '2001:db8::/33']), 'An invalid DNS64 prefix.');

// Query name minimisation: on without a saved choice, off only when saved so; strict mode needs it.
$doc = $document('');
$shown = ResolverOptions::snapshot($doc);
$check($shown['qname-minimisation'] && !$shown['qname-minimisation-strict'], 'Minimisation is on without a saved choice.');
$check(str_contains($render($doc), "  qname-minimisation: yes\n") && str_contains($render($doc), "  qname-minimisation-strict: no\n"), 'Default directives.');
$off = ResolverOptions::replace($doc, ['revision' => $shown['revision'], 'qname-minimisation' => false, 'qname-minimisation-strict' => true]);
$check(!$off['qname-minimisation'] && $off['revision'] !== $shown['revision'] && str_contains((string)$doc->saveXML(), '<qname-minimisation-off/>'), 'Turned off.');
$check(str_contains($render($doc), "  qname-minimisation: no\n") && str_contains($render($doc), "  qname-minimisation-strict: no\n"), 'Off directives.');
$on = ResolverOptions::replace($doc, ['revision' => $off['revision'], 'qname-minimisation' => true]);
$check($on['qname-minimisation'] && !str_contains((string)$doc->saveXML(), 'qname-minimisation-off') && str_contains($render($doc), "  qname-minimisation-strict: yes\n"), 'Turned on again.');
$check(str_contains($render($document('<qname-minimisation-strict/>')), "  qname-minimisation-strict: yes\n"), 'Strict on the default.');

$log = tempnam(sys_get_temp_dir(), 'dns');
file_put_contents($log, "Nov 29 10:00:00 fw unbound[7]: info: start\nNov 29 10:00:01 fw unbound[7]: error: second\n");
$read = (new ResolverLog($log))->read('error');
unlink($log);
$check($read['available'] && count($read['rows']) === 1 && $read['rows'][0]['message'] === 'error: second', 'Resolver log.');

echo "Resolver listener, custom options, advanced settings and log passed.\n";
