<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Vpn\Ipsec\ConfFormatter;
use FreeSense\Vpn\Ipsec\GatewayScan;
use FreeSense\Vpn\Ipsec\IpsecSection;
use FreeSense\Vpn\Ipsec\Lifetimes;
use FreeSense\Vpn\Ipsec\StrongswanConfWriter;
use FreeSense\Vpn\Ipsec\SwanctlWriter;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/FakeIpsecHost.php';

function ipsecCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

/* Synthetic PKI: a CA, a site certificate (phase 1 #2) and a server certificate (mobile phase 1 #4), plus a CRL record. */
function ipsecPki(DOMDocument $doc): array {
	$caKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
	$caCsr = openssl_csr_new(['commonName' => 'FreeSense Test CA'], $caKey, ['digest_alg' => 'sha256']);
	$caCrt = openssl_csr_sign($caCsr, null, $caKey, 30, ['digest_alg' => 'sha256'], 1);
	openssl_x509_export($caCrt, $caPem);
	$records = [['ca', 'ca0000000001', 'Test CA', $caPem, null]];
	foreach (['c0ffee000001' => 'site.example.test', 'c0ffee000002' => 'vpn.example.test'] as $refid => $cn) {
		$key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
		$csr = openssl_csr_new(['commonName' => $cn], $key, ['digest_alg' => 'sha256']);
		openssl_x509_export(openssl_csr_sign($csr, $caPem, $caKey, 30, ['digest_alg' => 'sha256'], 2), $pem);
		openssl_pkey_export($key, $prv);
		$records[] = ['cert', $refid, $cn, $pem, $prv];
	}
	foreach ($records as [$section, $refid, $descr, $crt, $prv]) {
		$node = $doc->documentElement->appendChild($doc->createElement($section));
		$node->appendChild($doc->createElement('refid', $refid));
		$node->appendChild($doc->createElement('descr', $descr));
		if ($section === 'cert') {
			$node->appendChild($doc->createElement('caref', 'ca0000000001'));
		}
		$node->appendChild($doc->createElement('crt', base64_encode($crt)));
		if ($prv !== null) {
			$node->appendChild($doc->createElement('prv', base64_encode($prv)));
		}
	}
	$crl = $doc->documentElement->appendChild($doc->createElement('crl'));
	$crl->appendChild($doc->createElement('refid', 'crl000000001'));
	$crl->appendChild($doc->createElement('caref', 'ca0000000001'));
	$crl->appendChild($doc->createElement('descr', 'Test CRL'));
	$crl->appendChild($doc->createElement('text', base64_encode("-----BEGIN X509 CRL-----\nsynthetic\n-----END X509 CRL-----\n")));
	return ['caHash' => openssl_x509_parse($caPem)['hash'], 'caPem' => $caPem];
}

$doc = new DOMDocument();
$doc->preserveWhiteSpace = false;
ipsecCheck($doc->load(__DIR__ . '/fixtures/ipsec/config-1.2-ipsec.xml') === true, 'The IPsec fixture did not load.');
$pki = ipsecPki($doc);
$host = new FakeIpsecHost();
$ipsec = new IpsecSection($doc);
$scan = new GatewayScan($ipsec, $host);
$plan = (new SwanctlWriter('/var/etc/ipsec'))->build($doc, $ipsec, $scan, $host);
$strongswan = (new ConfFormatter())->format((new StrongswanConfWriter('/var/etc/ipsec'))->tree($doc, $ipsec, $scan, $host));

$golden = static function (string $name, string $actual) use ($pki): string {
	$path = __DIR__ . '/fixtures/ipsec/' . $name;
	$actual = str_replace($pki['caHash'], '{CAHASH}', $actual);
	if (getenv('FREESENSE_IPSEC_GOLDEN') === 'write') {
		file_put_contents($path, $actual);
	}
	return (string)file_get_contents($path);
};
ipsecCheck($golden('swanctl.conf.golden', $plan->text) === str_replace($pki['caHash'], '{CAHASH}', $plan->text),
	'swanctl.conf differs from the pinned-format golden text.');
ipsecCheck($golden('strongswan.conf.golden', $strongswan) === $strongswan, 'strongswan.conf differs from the pinned-format golden text.');

/* Gateway scan: resolution, interfaces_use devices, VTI phase 1, ping hosts, mobile method; disabled entries ignored. */
ipsecCheck($scan->remoteGateways === ['198.51.100.2' => '198.51.100.2', 'peer.example.test' => '198.51.100.20', '203.0.113.9' => '203.0.113.9'],
	'Remote gateways were not resolved like rgmap.');
ipsecCheck($scan->hostnames === ['peer.example.test'] && $scan->vtiPhase1 === ['3'] && $scan->mobileAuth === 'eap-radius' && $scan->aggressivePsk === false,
	'The gateway scan missed the DNS watcher, VTI or mobile facts.');
ipsecCheck($scan->pingHosts === [['source' => '192.168.1.1', 'target' => '10.20.0.1']], 'The keep-alive ping source is not the LAN address inside the local network.');

/* Files: key and certificate per certificate phase 1, the CA by subject hash, the CRL; keys private. */
$files = $plan->files;
ipsecCheck(isset($files['/var/etc/ipsec/private/cert-2.key'], $files['/var/etc/ipsec/x509/cert-2.crt'], $files['/var/etc/ipsec/private/cert-4.key'],
	$files['/var/etc/ipsec/x509ca/' . $pki['caHash'] . '.0'], $files['/var/etc/ipsec/x509crl/crl000000001.crl']), 'Credential files are missing.');
ipsecCheck($files['/var/etc/ipsec/private/cert-2.key']['mode'] === 0600 && $files['/var/etc/ipsec/x509ca/' . $pki['caHash'] . '.0']['content'] === $pki['caPem'],
	'Key mode or CA content is wrong.');
ipsecCheck($plan->vtiDevices === ['ipsec5'] && $plan->natRules === true, 'VTI device list or NAT flag is wrong.');
ipsecCheck(!str_contains($plan->text, 'disabled-psk') && !str_contains($plan->text, 'con5'), 'A disabled phase 1 reached swanctl.conf.');

/* Lifetimes follow ipsec_get_*_time(). */
$t = new Lifetimes(['iketype' => 'ikev2', 'lifetime' => '28800']);
ipsecCheck([$t->rekey(), $t->reauth(), $t->life(), $t->over(), $t->rand()] === [25920, 0, 28800, 2880, 2880], 'Phase 1 IKEv2 timers differ.');
$t = new Lifetimes(['iketype' => 'ikev1', 'lifetime' => '3600']);
ipsecCheck([$t->rekey(), $t->reauth(), $t->life(), $t->over()] === [3240, 3240, 3600, 360], 'Phase 1 IKEv1 timers differ.');
$t = new Lifetimes(['lifetime' => '']);
ipsecCheck([$t->rekey(), $t->life(), $t->rand()] === [3600, 4000, 400], 'Phase 2 default timers differ.');

/* One setting stays one line: control characters and braces are refused, comments are flattened. */
$formatter = new ConfFormatter();
$text = $formatter->format(['a' => ['# x' . "\n" . 'y', 'ok' => 'v', 'bad' => "v\nnext = 1", 'brace' => 'x}', 'empty' => []]]);
ipsecCheck($text === "a {\n\t# x y\n\tok = v\n}\n" && $formatter->skipped() === ['bad', 'brace'], 'Formatter accepted a line break or brace.');

/* Identities (ipsec_fixup_id) */
ipsecCheck(SwanctlWriter::identityText('asn1dn', 'CN=x') === '"CN=x"' && SwanctlWriter::identityText('asn1dn', '#3012') === '"asn1dn:#3012"'
	&& SwanctlWriter::identityText('keyid', 'k') === '"keyid:k"' && SwanctlWriter::identityText('fqdn', 'a.b') === 'fqdn:a.b'
	&& SwanctlWriter::identityText('any', '') === '%any' && SwanctlWriter::identityText('address', '192.0.2.1') === '192.0.2.1', 'Identity text differs.');

/* CARP backup: tunnels on a backup VIP never initiate. */
$backup = new FakeIpsecHost(backup: ['wan']);
$planBackup = (new SwanctlWriter())->build($doc, $ipsec, new GatewayScan($ipsec, $backup), $backup);
ipsecCheck(!str_contains($planBackup->text, 'start_action = start') && !str_contains($planBackup->text, 'start_action = trap') || str_contains($planBackup->text, 'bypasslan'),
	'A CARP backup tunnel would initiate.');
ipsecCheck(substr_count($planBackup->text, 'start_action = none') >= 4, 'CARP backup children were not set to none.');

echo "swanctl/strongswan golden text, gateway scan, credential files, timers, one-line formatting, identities and CARP backup passed.\n";
