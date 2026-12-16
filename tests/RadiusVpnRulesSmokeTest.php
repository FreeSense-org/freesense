<?php
/*
 * Copyright (c) 2026 The FreeSense Project
 * SPDX-License-Identifier: Apache-2.0
 * The VPN firewall rules a RADIUS server sends with Cisco-AVPair attributes.
 */

const LOG_PREFIX_OPENVPN = 'OpenVPN';

function logger($level, $message, ...$rest) {}
function localize_text(...$args) { return (count($args) == 1) ? $args[0] : sprintf(...$args); }
function is_ipaddrv4($ip) { return is_string($ip) && (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false); }
function is_ipaddrv6($ip) { return is_string($ip) && (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false); }
function is_ipaddr($ip) { return is_ipaddrv4($ip) || is_ipaddrv6($ip); }
function is_port($port) { return ctype_digit((string)$port) && ($port > 0) && ($port < 65536); }
function is_subnetv6($subnet) {
	$parts = explode('/', (string)$subnet);
	return (count($parts) == 2) && is_ipaddrv6($parts[0]) && ctype_digit($parts[1]);
}

function check(bool $ok, string $message): void {
	if (!$ok) {
		fwrite(STDERR, "FAIL: {$message}\n");
		exit(1);
	}
}

$source = file_get_contents(dirname(__DIR__) . '/src/etc/inc/util.inc');
foreach (['cisco_to_cidr', 'cisco_extract_index', 'parse_cisco_acl_rule', 'parse_cisco_acl'] as $name) {
	$start = strpos($source, "function {$name}(");
	eval(substr($source, $start, strpos($source, "\n}\n", $start) - $start + 3));
}

$attributes = ['framed_ip' => ''];
$rules = parse_cisco_acl(['ciscoavpair' => [
	'ip:inacl#2=deny ip any any',
	'ip:inacl#1=permit tcp 10.0.0.0 0.0.0.255 host 192.168.1.5 eq 443',
	'ip:dns-servers=192.0.2.1 192.0.2.2',
	'ip:route=10.9.0.0 255.255.0.0',
	'shell:priv-lvl=15'
]], 'ovpns1');
$lines = array_map('trim', explode("\n", trim($rules)));
check($lines === [
	'pass in quick on ovpns1 inet proto tcp from 10.0.0.0/24 to 192.168.1.5 port = 443',
	'block in quick on ovpns1 inet from any to any'
], 'the rules are written in the order of their numbers');
check($attributes['dns-servers'] === ['192.0.2.1', '192.0.2.2'], 'the DNS servers are read');
check($attributes['routes'] === ['10.9.0.0 255.255.0.0'], 'the routes are read');
check(parse_cisco_acl([], 'ovpns1') === '', 'no attributes, no rules');

/* A rule that is left out could give more access than intended. */
foreach (['ip:inacl#1=deny gre any any', 'ip:inacl#1=deny tcp any', 'ip:inacl#1=drop ip any any', 'ip:inacl=deny ip any any'] as $bad) {
	check(parse_cisco_acl(['ciscoavpair' => [$bad, 'ip:inacl#9=permit ip any any']], 'ovpns1') === false, "refused: {$bad}");
}

/* Vendor 9, attribute 1 must reach parse_cisco_acl(). */
check(str_contains(file_get_contents(dirname(__DIR__) . '/src/etc/inc/auth.inc'), "\$out['ciscoavpair'][]"), 'the attribute is read from the reply');

echo "RADIUS VPN rules smoke test passed.\n";
