<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Vpn\Ipsec\IpsecSection;
use FreeSense\Vpn\Ipsec\IpsecStatus;
use FreeSense\Vpn\Ipsec\SetkeyDump;
use FreeSense\Vpn\Ipsec\ViciCodec;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/FakeIpsecHost.php';

function statusCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

/* VICI wire format: sections, key/values and lists round-trip; malformed input is refused. */
$message = ['con1' => ['uniqueid' => '3', 'state' => 'ESTABLISHED',
	'child-sas' => ['con1-7' => ['name' => 'con1', 'local-ts' => ['192.168.1.0/24'], 'remote-ts' => ['10.20.0.0/16', '10.21.0.5/32']]]]];
$packet = ViciCodec::packet(ViciCodec::EVENT, 'list-sa', $message);
statusCheck(unpack('N', substr($packet, 0, 4))[1] === strlen($packet) - 4, 'VICI length prefix is wrong.');
$decoded = ViciCodec::decodePacket(substr($packet, 4));
statusCheck($decoded['type'] === ViciCodec::EVENT && $decoded['name'] === 'list-sa' && $decoded['message'] === $message, 'VICI round trip changed the message.');
statusCheck(ViciCodec::decodePacket(substr(ViciCodec::packet(ViciCodec::CMD_RESPONSE, '', ['success' => 'yes']), 4))['message'] === [
	'success' => 'yes'], 'A response has no name.');
foreach (["\x01\x03ab", "\x02", "\x03\x01a\x00\x05ab", "\x04\x01l\x05\x00\x01", "\x09"] as $bad) {
	try {
		ViciCodec::decode($bad);
		throw new RuntimeException('Malformed VICI data was decoded.');
	} catch (InvalidArgumentException) {}
}

/* setkey parsers (FreeBSD 16 output shape); keys are never kept. */
$sad = "10.66.0.1 10.66.0.2\n\tesp mode=tunnel spi=3459507388(0xce33e4bc) reqid=1(0x00000001)\n\tE: aes-gcm-16  0123456789abcdef0123456789abcdef01234567\n"
	. "\tseq=0x00000006 replay=0 flags=0x00000000 state=mature \n\tcurrent: 840(bytes)\thard: 0(bytes)\tsoft: 0(bytes)\n"
	. "10.66.0.2 10.66.0.1\n\tesp mode=tunnel spi=3454997244(0xcdef12fc) reqid=1(0x00000001)\n\tE: aes-cbc  00112233\n\tA: hmac-sha2-256  aabbcc\n\tcurrent: 504(bytes)\thard: 0(bytes)\n";
$rows = SetkeyDump::parseAssociations($sad);
statusCheck(count($rows) === 2 && $rows[0]['spi'] === 'ce33e4bc' && $rows[0]['reqid'] === '00000001' && $rows[0]['ealgo'] === 'aes-gcm-16' && $rows[0]['data'] === '840'
	&& $rows[1]['ealgo'] === 'aes-cbc' && !str_contains(json_encode($rows), '0123456789abcdef'), 'SAD parse is wrong or kept key material.');
statusCheck(SetkeyDump::parseAssociations("No SAD entries.\n") === [], 'An empty SAD is not empty.');
$spd = "192.168.71.0/24[any] 10.71.0.0/24[any] any\n\tout ipsec\n\tesp/tunnel/10.66.0.1-10.66.0.2/unique:1\n\tspid=2 seq=1 pid=1 scope=global \n\trefcnt=1\n"
	. "0.0.0.0/0[any] 0.0.0.0/0[any] any\n\tin ipsec\n\tesp/tunnel/10.66.0.2-10.66.0.1/unique:5001\n\tspid=5 seq=0 pid=1 scope=ifnet ifname=ipsec1\n\trefcnt=1\n"
	. "192.168.1.0/24[any] 192.168.1.0/24[any] any\n\tout none\n\tspid=9 seq=2 pid=1 scope=global\n";
$policies = SetkeyDump::parsePolicies($spd);
statusCheck(count($policies) === 2 && $policies[0]['dir'] === 'out' && $policies[0]['src'] === '10.66.0.1' && $policies[0]['reqid'] === '1'
	&& $policies[1]['scope'] === 'ifnet' && $policies[1]['ifname'] === 'ipsec1', 'SPD parse is wrong or kept the bypass entry.');

/* Overview from list-sa events and the fixture tunnels. */
$doc = new DOMDocument();
$doc->load(__DIR__ . '/fixtures/ipsec/config-1.2-ipsec.xml');
$ipsec = new IpsecSection($doc);
$status = new IpsecStatus($ipsec, new FakeIpsecHost());
$events = [
	['con1' => ['uniqueid' => '4', 'version' => '2', 'state' => 'ESTABLISHED', 'local-host' => '192.0.2.1', 'local-port' => '4500', 'local-id' => '192.0.2.1',
		'remote-host' => '198.51.100.2', 'remote-port' => '4500', 'remote-id' => '198.51.100.2', 'initiator' => 'yes', 'initiator-spi' => 'aa', 'responder-spi' => 'bb',
		'encr-alg' => 'AES_CBC', 'encr-keysize' => '256', 'integ-alg' => 'HMAC_SHA2_256_128', 'prf-alg' => 'PRF_HMAC_SHA2_256', 'dh-group' => 'MODP_2048',
		'established' => '120', 'rekey-time' => '25000',
		'child-sas' => ['con1-9' => ['name' => 'con1', 'uniqueid' => '9', 'state' => 'INSTALLED', 'local-ts' => ['192.168.1.0/24', '172.31.10.0/24|192.168.10.0/24'],
			'remote-ts' => ['10.20.0.0/16'], 'bytes-in' => '840', 'bytes-out' => '504', 'packets-in' => '6', 'packets-out' => '6', 'encr-alg' => 'AES_GCM_16', 'encr-keysize' => '128']]]],
	['con-mobile' => ['uniqueid' => '5', 'version' => '2', 'state' => 'ESTABLISHED', 'remote-eap-id' => 'roadwarrior', 'remote-vips' => ['10.7.200.1'], 'child-sas' => []]],
];
$overview = $status->overview(IpsecStatus::flatten($events));
$byConid = array_column($overview['rows'], null, 'conid');
statusCheck($byConid['con1']['status'] === 'connected' && $byConid['con1']['local']['host'] === '192.0.2.1:4500' && $byConid['con1']['local']['spi'] === 'aa'
	&& $byConid['con1']['children'][0]['local'] === ['192.168.1.0/24', '192.168.10.0/24'] && $byConid['con1']['children'][0]['descr'] === 'Multiple'
	&& $byConid['con1']['down'] === [], 'IKEv2 SA, NAT-stripped selectors or combined child marking is wrong.');
statusCheck($byConid['con-mobile']['ikeid'] === '4' && $byConid['con-mobile']['remote']['user'] === 'roadwarrior' && $byConid['con-mobile']['remote']['vips'] === ['10.7.200.1'],
	'The mobile SA did not map to its phase 1 or lost the EAP identity.');
statusCheck(isset($byConid['con2']) && $byConid['con2']['status'] === 'down' && isset($byConid['con3']) && !isset($byConid['con5']),
	'Phase 1 entries without an SA are not listed as down, or a disabled one is listed.');
statusCheck($overview['summary'] === ['up' => 2, 'connecting' => 0, 'down' => 2, 'waiting' => 0, 'children' => 1], 'Summary counts are wrong.');
statusCheck($status->idsOf('con2_4') === ['2', '4'] && $status->idsOf('con-mobile') === ['4', ''], 'Connection id parsing is wrong.');

/* Leases from get-pools */
$leases = IpsecStatus::leases(['mobile-pool-v4' => ['base' => '10.7.200.0', 'size' => '254', 'online' => '1', 'offline' => '0',
	'leases' => ['0' => ['address' => '10.7.200.1', 'identity' => 'roadwarrior', 'status' => 'online']]]]);
statusCheck($leases === [['name' => 'mobile-pool-v4', 'base' => '10.7.200.0', 'online' => 1, 'offline' => 0, 'size' => 254,
	'leases' => [['host' => '10.7.200.1', 'status' => 'online', 'id' => 'roadwarrior']]]], 'Lease mapping is wrong.');

echo "VICI codec, setkey SAD/SPD parsers, status overview, connection ids and leases passed.\n";
