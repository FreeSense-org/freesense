<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Native IPsec acceptance driver (product side, run inside the VNET jail "ipsa" by ipsec-vnet.sh). It builds a 1.2-format
// configuration for one scenario, runs the real IpsecService (swanctl writer, charon under daemon(8), swanctl --load-all),
// then reads status through the PHP VICI client and the kernel tables through setkey.
// Usage: ipsec-product.php psk|cert|mobile|vti apply|status|stop <pki-dir>
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\PrivateServiceState;
use FreeSense\Vpn\Ipsec\IpsecSection;
use FreeSense\Vpn\Ipsec\IpsecService;
use FreeSense\Vpn\Ipsec\IpsecStatus;
use FreeSense\Vpn\Ipsec\NativeIpsecHost;
use FreeSense\Vpn\Ipsec\SetkeyDump;
use FreeSense\Vpn\Ipsec\ViciClient;

require dirname(__DIR__, 2) . '/src/usr/local/FreeSense/autoload.php';
[$scenario, $action, $pki] = [$argv[1] ?? 'psk', $argv[2] ?? 'apply', $argv[3] ?? '/build/ipsec-test/pki'];
$b64 = static fn(string $file): string => base64_encode((string)file_get_contents("$pki/$file"));
$enc = '<encryption><item><encryption-algorithm><name>aes</name><keylen>256</keylen></encryption-algorithm><hash-algorithm>sha256</hash-algorithm>'
	. '<prf-algorithm>sha256</prf-algorithm><dhgroup>14</dhgroup></item></encryption>';
$p2esp = '<protocol>esp</protocol><encryption-algorithm-option><name>aes</name><keylen>auto</keylen></encryption-algorithm-option>'
	. '<encryption-algorithm-option><name>aes128gcm</name><keylen>128</keylen></encryption-algorithm-option><hash-algorithm-option>hmac_sha256</hash-algorithm-option>'
	. '<pfsgroup>14</pfsgroup><lifetime>3600</lifetime><rekey_time></rekey_time><rand_time></rand_time><pinghost></pinghost><keepalive>disabled</keepalive>';
$p1 = match ($scenario) {
	'psk' => "<phase1><ikeid>1</ikeid><iketype>ikev2</iketype><interface>wan</interface><remote-gateway>10.66.0.2</remote-gateway><protocol>inet</protocol>"
		. "<myid_type>myaddress</myid_type><myid_data></myid_data><peerid_type>peeraddress</peerid_type><peerid_data></peerid_data>$enc<lifetime>28800</lifetime>"
		. "<rekey_time></rekey_time><reauth_time></reauth_time><rand_time></rand_time><pre-shared-key>native-test-psk-7f3a9c</pre-shared-key>"
		. "<authentication_method>pre_shared_key</authentication_method><descr>Native PSK</descr><nat_traversal>on</nat_traversal><mobike>off</mobike>"
		. "<startaction></startaction><closeaction></closeaction><dpd_delay>10</dpd_delay><dpd_maxfail>5</dpd_maxfail></phase1>"
		. "<phase2><ikeid>1</ikeid><uniqid>5f1b00000001</uniqid><mode>tunnel</mode><reqid>1</reqid><localid><type>lan</type></localid>"
		. "<remoteid><type>network</type><address>10.71.0.0</address><netbits>24</netbits></remoteid>$p2esp<descr>LAN to peer</descr></phase2>",
	'cert' => "<phase1><ikeid>1</ikeid><iketype>ikev2</iketype><interface>wan</interface><remote-gateway>10.66.0.2</remote-gateway><protocol>inet</protocol>"
		. "<myid_type>fqdn</myid_type><myid_data>fw.example.test</myid_data><peerid_type>fqdn</peerid_type><peerid_data>peer.example.test</peerid_data>$enc"
		. "<lifetime>28800</lifetime><rekey_time></rekey_time><reauth_time></reauth_time><rand_time></rand_time><pre-shared-key></pre-shared-key>"
		. "<certref>fwcert000001</certref><caref>testca000001</caref><authentication_method>cert</authentication_method><descr>Native certificate</descr>"
		. "<nat_traversal>on</nat_traversal><mobike>off</mobike><startaction></startaction><closeaction></closeaction><dpd_delay>10</dpd_delay><dpd_maxfail>5</dpd_maxfail></phase1>"
		. "<phase2><ikeid>1</ikeid><uniqid>5f1b00000002</uniqid><mode>tunnel</mode><reqid>1</reqid><localid><type>lan</type></localid>"
		. "<remoteid><type>network</type><address>10.71.0.0</address><netbits>24</netbits></remoteid>$p2esp<descr>LAN to peer (cert)</descr></phase2>",
	'vti' => "<phase1><ikeid>1</ikeid><iketype>ikev2</iketype><interface>wan</interface><remote-gateway>10.66.0.2</remote-gateway><protocol>inet</protocol>"
		. "<myid_type>myaddress</myid_type><myid_data></myid_data><peerid_type>peeraddress</peerid_type><peerid_data></peerid_data>$enc<lifetime>28800</lifetime>"
		. "<rekey_time></rekey_time><reauth_time></reauth_time><rand_time></rand_time><pre-shared-key>native-test-psk-7f3a9c</pre-shared-key>"
		. "<authentication_method>pre_shared_key</authentication_method><descr>Native VTI</descr><nat_traversal>on</nat_traversal><mobike>off</mobike>"
		. "<startaction></startaction><closeaction></closeaction></phase1>"
		. "<phase2><ikeid>1</ikeid><uniqid>5f1b00000003</uniqid><mode>vti</mode><reqid>1</reqid><localid><type>address</type><address>10.99.0.1</address></localid>"
		. "<remoteid><type>address</type><address>10.99.0.2</address></remoteid>$p2esp<descr>Routed</descr></phase2>",
	'mobile' => "<client><enable></enable><user_source>Local Database</user_source><pool_address>10.7.200.0</pool_address><pool_netbits>24</pool_netbits>"
		. "<dns_server1>192.0.2.53</dns_server1></client>"
		. "<phase1><ikeid>1</ikeid><iketype>ikev2</iketype><interface>wan</interface><mobile></mobile><protocol>inet</protocol>"
		. "<myid_type>fqdn</myid_type><myid_data>fw.example.test</myid_data><peerid_type>any</peerid_type><peerid_data></peerid_data>$enc<lifetime>28800</lifetime>"
		. "<rekey_time></rekey_time><reauth_time></reauth_time><rand_time></rand_time><pre-shared-key></pre-shared-key><certref>fwcert000001</certref>"
		. "<authentication_method>eap-mschapv2</authentication_method><descr>Native mobile EAP</descr><nat_traversal>on</nat_traversal><mobike>on</mobike>"
		. "<startaction></startaction><closeaction></closeaction></phase1>"
		. "<phase2><ikeid>1</ikeid><uniqid>5f1b00000004</uniqid><mode>tunnel</mode><reqid>1</reqid><localid><type>lan</type></localid><remoteid><type>mobile</type></remoteid>"
		. "<mobile></mobile>$p2esp<descr>Mobile LAN</descr></phase2>"
		. "<mobilekey><ident>roadwarrior</ident><type>EAP</type><pre-shared-key>native-eap-secret-91</pre-shared-key><ident_type>none</ident_type>"
		. "<pool_address></pool_address><pool_netbits></pool_netbits><dns_address></dns_address></mobilekey>",
	default => throw new InvalidArgumentException('Unknown scenario.'),
};
$xml = '<?xml version="1.0"?><freesense format="2.0"><interfaces>'
	. '<wan><enable/><if>' . getenv('IPSEC_WAN') . '</if><descr>WAN</descr><ipaddr>10.66.0.1</ipaddr><subnet>24</subnet></wan>'
	. '<lan><enable/><if>' . getenv('IPSEC_LAN') . '</if><descr>LAN</descr><ipaddr>192.168.71.1</ipaddr><subnet>24</subnet></lan></interfaces>'
	. '<ipsec>' . $p1 . '<logging><ike>2</ike><cfg>2</cfg></logging></ipsec>'
	. '<ca><refid>testca000001</refid><descr>Native test CA</descr><crt>' . $b64('ca.crt') . '</crt></ca>'
	. '<cert><refid>fwcert000001</refid><descr>fw.example.test</descr><caref>testca000001</caref><crt>' . $b64('fw.crt') . '</crt><prv>' . $b64('fw.key') . '</prv></cert>'
	. '</freesense>';
$doc = new DOMDocument();
$doc->loadXML($xml);
try {
	$snapshot = (new SnapshotCollector())->collect();
} catch (Throwable) {
	$snapshot = InterfaceSnapshot::fromRows([
		['name' => getenv('IPSEC_WAN'), 'flags' => ['up'], 'addresses' => [['family' => 'inet', 'address' => '10.66.0.1', 'prefix' => 24]]],
		['name' => getenv('IPSEC_LAN'), 'flags' => ['up'], 'addresses' => [['family' => 'inet', 'address' => '192.168.71.1', 'prefix' => 24]]],
	]);
}
$state = new PrivateServiceState('/var/run/freesense-ipsec');
$service = new IpsecService($state);
$out = static fn(mixed $v) => print(json_encode($v, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
switch ($action) {
	case 'apply':
		$out($state->exclusive(static fn() => $service->apply($doc, $snapshot)));
		break;
	case 'stop':
		$state->exclusive(static fn() => $service->stop($snapshot));
		echo "stopped\n";
		break;
	case 'connect':
		$service->initiate('child', 'con1');
		echo "initiated\n";
		break;
	case 'status':
		$status = new IpsecStatus(new IpsecSection($doc), new NativeIpsecHost($doc, $snapshot));
		$vici = new ViciClient();
		$overview = $status->overview(IpsecStatus::flatten($vici->stream('list-sas', 'list-sa')));
		$out(['running' => $service->running(), 'summary' => $overview['summary'], 'rows' => array_map(static fn(array $r): array => [
			'status' => $r['status'], 'conid' => $r['conid'], 'local' => $r['local'], 'remote' => $r['remote'], 'algorithms' => $r['algorithms'] ?? [],
			'children' => array_map(static fn(array $c): array => ['name' => $c['name'], 'state' => $c['state'], 'local' => $c['local'], 'remote' => $c['remote'],
				'algorithms' => $c['algorithms'], 'bytesIn' => $c['bytesIn'], 'bytesOut' => $c['bytesOut']], $r['children'])], $overview['rows']),
			'leases' => IpsecStatus::leases($vici->request('get-pools', ['leases' => 'yes'])),
			'sad' => (new SetkeyDump())->associations(), 'spd' => (new SetkeyDump())->policies()]);
		break;
}
