<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Dns\ResolverConfig;
use FreeSense\Dns\ResolverSettings;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

function fwd(bool $ok, string $reason): void { if (!$ok) throw new RuntimeException($reason); }

// Forwarding mode (the 1.2 "Enable Forwarding Mode"): the root zone forwards to the System DNS servers, saved and learned.
$root = sys_get_temp_dir() . '/freesense-fwdmode-' . bin2hex(random_bytes(6));
mkdir($root . '/var/etc', 0700, true);
file_put_contents($root . '/var/etc/nameserver_em1', "198.51.100.53\n192.0.2.1\n127.0.0.1\n");
file_put_contents($root . '/var/etc/nameserver_v6em1', "2001:db8:ffff::53\nfe80::1%em1\n");
$snapshot = IfconfigFixture::snapshot("em0: flags=8843<UP,BROADCAST,RUNNING> mtu 1500\n\tinet 192.0.2.1/24\n");
$lan = '<interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>';
$doc = static fn(string $system, string $unbound): DOMDocument => ConfigurationDocument::parse('<freesense format="2.0">' . $lan
	. "<system>$system</system><unbound><enable/>$unbound</unbound></freesense>");
$upstreams = static fn(DOMDocument $d): array => ResolverConfig::upstreams($d, ResolverSettings::fromDocument($d), $snapshot, $root);

$saved = '<dnsserver>203.0.113.9</dnsserver><dns1host>dns.example.test</dns1host>';
$off = $doc($saved . '<dnsallowoverride/>', '');
fwd($upstreams($off) === [], 'Without the mode the resolver has no system upstreams.');
fwd(!ResolverSettings::fromDocument($off)->forwardSystem, 'The mode is off by default.');

$on = $doc($saved . '<dnsallowoverride/>', '<forwarding/>');
// Learned first, then the saved ones, as 1.2; this firewall, loopback and scoped link-local servers are skipped.
fwd($upstreams($on) === ['198.51.100.53', '2001:db8:ffff::53', '203.0.113.9'], 'Learned servers precede the saved ones: ' . json_encode($upstreams($on)));
$withoutOverride = $doc($saved, '<forwarding/>');
fwd($upstreams($withoutOverride) === ['203.0.113.9'], 'Learned servers need DNS Server Override.');
$explicit = $doc($saved, '<forwarding/><forwarder>203.0.113.9</forwarder><forwarder>192.0.2.77</forwarder>');
fwd($upstreams($explicit) === ['203.0.113.9', '192.0.2.77'], 'Explicit forwarders come first and are not repeated.');
$tls = $doc($saved, '<forwarding/><forward_tls_upstream/>');
fwd($upstreams($tls) === ['203.0.113.9#dns.example.test'], 'DNS over TLS keeps the saved host name of the server.');

$rendered = ResolverConfig::fromDocument($on, $snapshot);
$text = $rendered->render('/var/run/freesense-resolver');
fwd(str_contains($text, "forward-zone:\n  name: \".\"\n  forward-first: no\n  forward-addr: 203.0.113.9\n") || str_contains($text, 'forward-addr: 203.0.113.9'), 'The saved server is forwarded to.');
fwd(!str_contains($text, 'forward-addr: 192.0.2.1') && !str_contains($text, 'forward-addr: 127.0.0.1'), 'The firewall itself is not an upstream.');

// The flag round-trips through the saved forwarding settings; the revision changes with it.
$edit = $doc('', '');
$before = ResolverSettings::fromDocument($edit)->forwarding();
$after = ResolverSettings::replaceForwarders($edit, $before['revision'], [], [], null, true);
fwd($after['system'] === true && $after['revision'] !== $before['revision'] && str_contains((string)$edit->saveXML(), '<forwarding/>'), 'Enable the mode.');
$gone = ResolverSettings::replaceForwarders($edit, $after['revision'], [], [], null, false);
fwd($gone['system'] === false && $gone['revision'] === $before['revision'] && !str_contains((string)$edit->saveXML(), 'forwarding'), 'Disable the mode.');
$kept = ResolverSettings::replaceForwarders($edit, $gone['revision'], ['192.0.2.88'], []);
fwd($kept['system'] === false && $kept['forwarders'] === ['192.0.2.88'], 'Omitting the mode keeps it.');
