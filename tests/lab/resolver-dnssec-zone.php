<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/** Ephemeral root zone for the two-VNET lab. Sign RRsets with base OpenSSL and publish only public data. */
use FreeSense\System\CommandOutput;
if ($argc !== 3 || PHP_OS !== 'FreeBSD' || trim((string)shell_exec('/sbin/sysctl -n security.jail.jailed')) !== '1') exit(64);
[, $prefix, $work] = $argv;
require "$prefix/FreeSense/autoload.php";
if (!is_dir($work) || (fileperms($work) & 0777) !== 0700) exit(64);
umask(0077);
$openssl = static function(array $args): string {
	$cmd = CommandOutput::read(['/usr/bin/openssl', ...$args], 16384);
	if ($cmd->exitCode !== 0) throw new RuntimeException('Base OpenSSL could not sign the DNSSEC test zone.');
	return $cmd->stdout;
};
$private = "$work/signing.pem";
$input = "$work/signing-input";
$wireName = static function(string $owner): string {
	$wire = '';
	foreach (explode('.', rtrim($owner, '.')) as $label) if ($label !== '') $wire .= chr(strlen($label)) . $label;
	return $wire . "\0";
};
try {
	$openssl(['genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',$private]);
	$modulus = trim($openssl(['rsa','-in',$private,'-noout','-modulus']));
	if (!preg_match('/\AModulus=([0-9A-Fa-f]{512})\z/', $modulus, $m)) throw new RuntimeException('Unexpected test key modulus.');
	$key = "\x03\x01\x00\x01" . hex2bin($m[1]);
	$dnskey = pack('nCC',257,3,8) . $key;
	$sum = 0;
	foreach (str_split($dnskey) as $i => $byte) $sum += ord($byte) << ($i % 2 === 0 ? 8 : 0);
	$tag = ($sum + ($sum >> 16)) & 65535;
	file_put_contents("$work/anchor.ds", ". IN DS $tag 8 2 " . strtoupper(hash('sha256', "\0" . $dnskey)) . "\n");
	$records = [
		['.',48,'DNSKEY',$dnskey,'257 3 8 '.base64_encode($key)],
		['.',6,'SOA',$wireName('ns.') . $wireName('hostmaster.') . pack('NNNNN',1,300,60,300,30),'ns. hostmaster. 1 300 60 300 30'],
		['.',2,'NS',$wireName('ns.'),'ns.'],
	];
	foreach (['ns.'=>'192.0.2.2','valid.dns-lab.'=>'203.0.113.21','bogus.dns-lab.'=>'203.0.113.22','fresh.dns-lab.'=>'203.0.113.23'] as $name=>$address) {
		$records[] = [$name,1,'A',inet_pton($address),$name === 'bogus.dns-lab.' ? '203.0.113.99' : $address];
	}
	$lines = [];
	$from = time()-3600; $until = time()+86400;
	foreach ($records as [$name,$type,$mnemonic,$wire,$presentation]) {
		$labels = $name === '.' ? 0 : substr_count($name,'.');
		$header = pack('nCCNNNn',$type,8,$labels,60,$until,$from,$tag) . "\0";
		file_put_contents($input,$header . $wireName($name) . pack('nnNn',$type,1,60,strlen($wire)) . $wire);
		$signature = base64_encode($openssl(['dgst','-sha256','-sign',$private,$input]));
		$lines[] = "$name 60 IN $mnemonic $presentation";
		$lines[] = "$name 60 IN RRSIG $mnemonic 8 $labels 60 ".gmdate('YmdHis',$until).' '.gmdate('YmdHis',$from)." $tag . $signature";
	}
	// The split-horizon service answers without any delegated DNSSEC data.
	$lines[] = "unsigned.internal-lab. 60 IN A 203.0.113.24";
	file_put_contents("$work/root.zone", implode("\n",$lines)."\n");
} finally {
	foreach ([$private,$input] as $path) if (is_file($path)) unlink($path);
}

