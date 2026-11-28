<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\Accounts\PasswordHasher;
use FreeSense\Auth\Servers\AuthServers;
use FreeSense\Auth\Servers\ConfiguredCaRefids;
use FreeSense\Auth\Servers\ExternalAuthenticator;
use FreeSense\Auth\Servers\LdapClient;
use FreeSense\Auth\Servers\NativeLdapTransport;
use FreeSense\Auth\Servers\RadiusClient;
use FreeSense\Auth\Servers\RadiusTransport;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Http\OpenVpn\OpenVpnClientForm;
use FreeSense\Http\OpenVpn\OpenVpnOverrideForm;
use FreeSense\Http\OpenVpn\OpenVpnServerForm;
use FreeSense\Http\OpenVpn\OpenVpnStatusForm;
use FreeSense\Http\ScalarInput;
use FreeSense\Vpn\OpenVpn\ClientEditor;
use FreeSense\Vpn\OpenVpn\CryptoCatalog;
use FreeSense\Vpn\OpenVpn\EditorErrors;
use FreeSense\Vpn\OpenVpn\EditorOptions;
use FreeSense\Vpn\OpenVpn\ManagementStatus;
use FreeSense\Vpn\OpenVpn\OpenVpnSection;
use FreeSense\Vpn\OpenVpn\OverrideEditor;
use FreeSense\Vpn\OpenVpn\ServerEditor;
use FreeSense\Vpn\OpenVpn\TlsVerification;
use FreeSense\Vpn\OpenVpn\UserAuthenticator;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

/* The OpenVPN editors keep the pinned 1.2 records; saving one leaves every other byte of the document unchanged (synthetic data). */
function expectEditor(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function refusedFields(callable $operation): array {
	try {
		$operation();
	} catch (EditorErrors $errors) {
		return $errors->errors;
	}
	throw new RuntimeException('Expected refused editor fields.');
}

$xml = file_get_contents(__DIR__ . '/fixtures/openvpn/openvpn-1.2.xml');
$key = "-----BEGIN OpenVPN Static key V1-----\nsynthetic\n-----END OpenVPN Static key V1-----\n";
$keygen = static fn(): string => $key;
$crypto = new CryptoCatalog(CryptoCatalog::DEFAULT_CIPHERS, CryptoCatalog::DEFAULT_DIGESTS);

// Every command descriptor registers with the shared validator and fits the request budget.
foreach ([...OpenVpnServerForm::cases(), ...OpenVpnClientForm::cases(), ...OpenVpnOverrideForm::cases(), ...OpenVpnStatusForm::cases()] as $form) {
	$schema = $form->schema();
	foreach ($schema['fields'] as $name => $field) {
		ScalarInput::validateDescriptor($field);
		expectEditor($field['required'] === true || ($field['sensitive'] ?? false), "$name of {$form->value} must always be submitted.");
	}
	expectEditor($schema['maxRequestBytes'] > 0 && str_starts_with($schema['path'], '/api/v1/'), 'Bad descriptor ' . $form->value);
}

// Re-saving the stored remote access server through its editor values gives back the stored record.
$doc = ConfigurationDocument::parse($xml);
$section = new OpenVpnSection($doc);
$options = new EditorOptions($doc, $crypto);
$server = $section->find('server', 1);
$values = ServerEditor::values($server);
expectEditor(!isset($values['tls']) && !isset($values['shared_key']) && $values['has_tls_key'] === true, 'Static keys must never reach the browser.');
$values['caref'] = '';
$errors = refusedFields(fn() => (new ServerEditor($keygen))->record($doc, $options, $server, $values, true));
expectEditor(isset($errors['caref']) && isset($errors['certref']), 'A TLS server needs its certificate authority and certificate.');
// The fixture has no certificate records; offer the referenced ones as the certificate manager would.
$withPki = ConfigurationDocument::parse(str_replace('</freesense>', '<ca><refid>65a1b2c3d4e5f</refid><descr>Lab CA</descr></ca>'
	. '<cert><refid>65a1b2c3d4e60</refid><descr>Server</descr></cert></freesense>', $xml));
$pkiOptions = new EditorOptions($withPki, $crypto);
$values = ServerEditor::values((new OpenVpnSection($withPki))->find('server', 1));
$values['tls'] = '';
// EditorOptions only lists certificates that carry a key; accept the stored reference the way an existing entry does.
$errors = refusedFields(fn() => (new ServerEditor($keygen))->record($withPki, $pkiOptions, (new OpenVpnSection($withPki))->find('server', 1), $values, true));
expectEditor(array_keys($errors) === ['certref', 'authmode'], 'Only the keyless certificate and the missing RADIUS server are refused: ' . json_encode($errors));

// A new server from the page defaults: the pinned element order and values, the next vpnid and port, generated keys.
$fresh = ConfigurationDocument::parse('<freesense format="2.0"><interfaces><wan><enable/><if>em0</if></wan></interfaces>'
	. '<openvpn><openvpn-server><vpnid>1</vpnid><mode>server_tls</mode><protocol>UDP4</protocol><interface>wan</interface><local_port>1194</local_port></openvpn-server></openvpn>'
	. '<keep>untouched &amp; byte exact</keep></freesense>');
$freshSection = new OpenVpnSection($fresh);
$defaults = ServerEditor::defaults($freshSection);
expectEditor($defaults['local_port'] === '1195', 'A new server takes the next free UDP port.');
$form = array_replace($defaults, ['mode' => 'p2p_shared_key', 'description' => 'Branch', 'tunnel_network' => '10.20.0.9/30', 'remote_network' => '192.168.70.0/24',
	'data_ciphers_fallback' => 'AES-256-CBC', 'disable' => false]);
$record = (new ServerEditor($keygen))->record($fresh, new EditorOptions($fresh, $crypto), null, $form, true);
expectEditor(array_slice(array_keys($record), 0, 9) === ['vpnid', 'mode', 'protocol', 'dev_mode', 'interface', 'ipaddr', 'local_port', 'description', 'custom_options']
	&& $record['vpnid'] === '2' && $record['shared_key'] === base64_encode($key) && $record['tunnel_network'] === '10.20.0.8/30'
	&& !isset($record['caref']) && $record['username_as_common_name'] === 'enabled' && $record['exit_notify'] === '1', 'Pinned shared key record: ' . json_encode($record));
$before = $fresh->saveXML();
$freshSection->saveInstance('server', $record);
$after = $fresh->saveXML();
expectEditor(str_contains($after, '<keep>untouched &amp; byte exact</keep>') && str_contains($after, '<openvpn-server><vpnid>2</vpnid><mode>p2p_shared_key</mode>')
	&& substr_count($after, '<openvpn-server>') === 2 && str_starts_with($after, substr($before, 0, strpos($before, '</openvpn-server>'))), 'Save changed unrelated bytes.');
$form['local_port'] = '1194';
$form['tunnel_network'] = '10.20.0.8/30';
$errors = refusedFields(fn() => (new ServerEditor($keygen))->record($fresh, new EditorOptions($fresh, $crypto), null, $form, true));
expectEditor(isset($errors['local_port']) && isset($errors['tunnel_network']), 'Port and tunnel network conflicts are refused: ' . json_encode($errors));
$errors = refusedFields(fn() => (new ServerEditor($keygen))->record($fresh, new EditorOptions($fresh, $crypto), null,
	array_replace($defaults, ['data_ciphers_fallback' => 'AES-256-GCM', 'custom_options' => 'up /tmp/x', 'mode' => 'p2p_shared_key', 'local_port' => '1300']), false));
expectEditor(isset($errors['custom_options']) && isset($errors['data_ciphers_fallback']), 'Advanced options need their privilege; AEAD needs TLS: ' . json_encode($errors));
$freshSection->deleteInstance('server', 2);
expectEditor($fresh->saveXML() === $before, 'Delete restores the document byte for byte.');

// Client: stored passwords stay on the appliance; an empty field keeps them, the remove switch drops them.
$doc = ConfigurationDocument::parse(str_replace('<auth_user></auth_user>', '<auth_user>branch</auth_user><auth_pass>synthetic-secret</auth_pass>', $xml));
$client = (new OpenVpnSection($doc))->find('client', 2);
$values = ClientEditor::values($client);
expectEditor(!isset($values['auth_pass']) && $values['has_auth_pass'] === true && $values['auth_user'] === 'branch', 'The client password must not reach the browser.');
$clientOptions = new EditorOptions(ConfigurationDocument::parse(
	str_replace('</freesense>', '<ca><refid>65a1b2c3d4e5f</refid><descr>Lab CA</descr></ca></freesense>', $xml)), $crypto);
$record = (new ClientEditor($keygen))->record($doc, $clientOptions, $client, ['certref' => '', 'crlref' => ''] + $values, true);
expectEditor($record['auth_pass'] === 'synthetic-secret' && array_key_first($record) === 'auth_user' && $record['tls'] === $client->value('tls'), 'Stored password or key kept.');
$record = (new ClientEditor($keygen))->record($doc, $clientOptions, $client, ['certref' => '', 'crlref' => '', 'auth_pass_clear' => true] + $values, true);
expectEditor(!isset($record['auth_pass']), 'The remove switch drops the stored password.');

// Override: the pinned record and refusals.
$doc = ConfigurationDocument::parse($xml);
$csc = (new OpenVpnSection($doc))->entries('csc')[1];
$values = OverrideEditor::values($csc);
expectEditor($values['override_options'] === 'push_reset' && $values['server_list'] === ['1'] && $values['keep_minimal'] === true, 'Override form values.');
$record = (new OverrideEditor())->record(new EditorOptions($doc, $crypto), $csc, $values, true);
expectEditor(array_keys($record) === ['push_reset', 'keep_minimal', 'server_list', 'custom_options', 'common_name', 'block', 'description', 'tunnel_network',
	'tunnel_networkv6', 'gateway', 'gateway6', 'local_network', 'local_networkv6', 'remote_network', 'remote_networkv6', 'push_blockoutsidedns', 'push_register_dns',
	'netbios_enable'] && $record['block'] === 'yes', 'Pinned override record: ' . json_encode(array_keys($record)));
$errors = refusedFields(fn() => (new OverrideEditor())->record(new EditorOptions($doc, $crypto), null,
	['common_name' => '../x', 'server_list' => ['3'], 'gateway' => '::1'], true));
expectEditor(isset($errors['common_name'], $errors['server_list'], $errors['gateway']), 'Override refusals: ' . json_encode($errors));

// Management interface answers.
$status =
	ManagementStatus::server(
	"OpenVPN CLIENT LIST\nHEADER,CLIENT_LIST,Common Name,...\nCLIENT_LIST,alice,198.51.100.7:51000,10.8.0.2,,1200,3400,2026-11-27 18:00:00,1795000000,alice,4,0,AES-256-GCM\n"
	. "ROUTING_TABLE,10.8.0.2,alice,198.51.100.7:51000,2026-11-27 18:00:01\nEND\n");
expectEditor($status['clients'][0]['client_id'] === '4' && $status['clients'][0]['cipher'] === 'AES-256-GCM'
	&& $status['routes'][0]['virtual_addr'] === '10.8.0.2', 'status 2 parse.');
$peer = ManagementStatus::peer("1795000000,RECONNECTING,tls-error,,,,,,\nEND\n");
expectEditor($peer['status'] === 'TLS Error, reconnecting', 'state 1 parse.');
$peer = ManagementStatus::peer("1795000000,CONNECTED,SUCCESS,10.9.0.2,203.0.113.9,1194,198.51.100.2,40000,\nEND\n", "TCP/UDP read bytes,99\nTCP/UDP write bytes,77\nEND\n");
expectEditor($peer['status'] === 'Connected (Success)' && $peer['bytes_recv'] === '99' && $peer['virtual_addr'] === '10.9.0.2', 'Connected peer parse.');
expectEditor(TlsVerification::good("OCSP Response Status: successful (0x0)\nCert Status: good") && !TlsVerification::good('Cert Status: revoked'), 'OCSP verdict.');
expectEditor((new TlsVerification('/nonexistent'))->accept($server, 1, 1, '') && !(new TlsVerification('/nonexistent'))->accept($server, 1, 2, ''), 'Certificate depth.');

// User authentication: Local Database with a synthetic bcrypt hash, the strict CN rule and unsafe names.
$hasher = new class implements PasswordHasher {
	public function hash(string $password): string { return 'h:' . $password; }
	public function verify(string $password, string $hash): bool { return $hash === 'h:' . $password; }
};
$doc = ConfigurationDocument::parse(str_replace('<interfaces>',
	'<system><user><name>vpnuser</name><uid>2001</uid><scope>user</scope><bcrypt-hash>h:fixture-pass</bcrypt-hash></user>'
	. '<user><name>gone</name><uid>2002</uid><scope>user</scope><disabled/><bcrypt-hash>h:fixture-pass</bcrypt-hash></user></system><interfaces>', $xml));
$noRadius = new class implements RadiusTransport {
	public function exchange(string $host, int $port, string $packet, int $timeout): ?string { return null; }
};
$external = new ExternalAuthenticator(new ConfiguredCaRefids(), new LdapClient(new NativeLdapTransport()), new RadiusClient($noRadius), 'openVPN');
$lines = [];
$auth = new UserAuthenticator($hasher, new AuthServers(new ConfiguredCaRefids()), $external, static function (string $line) use (&$lines): void { $lines[] = $line; });
$remote = (new OpenVpnSection($doc))->find('server', 1);
$now = 1795000000;
expectEditor($auth->authenticate($doc, $remote, 'vpnuser', 'fixture-pass', 'vpnuser', $now), 'A local user signs in.');
expectEditor(!$auth->authenticate($doc, $remote, 'vpnuser', 'wrong', 'vpnuser', $now), 'A wrong password is refused.');
expectEditor(!$auth->authenticate($doc, $remote, 'gone', 'fixture-pass', 'gone', $now), 'A disabled user is refused.');
expectEditor(!$auth->authenticate($doc, $remote, '../etc', 'fixture-pass', '../etc', $now), 'An unsafe name is refused.');
$strict = $remote->with(['strictusercn' => 'yes'] + $remote->values);
expectEditor(!$auth->authenticate($doc, $strict, 'vpnuser', 'fixture-pass', 'someone-else', $now)
	&& $auth->authenticate($doc, $strict, 'vpnuser', 'fixture-pass', 'VPNUSER', $now), 'Strict user-CN matching.');
expectEditor(!str_contains(implode("\n", $lines), 'fixture-pass'), 'A password reached the log.');
echo "OpenVpnEditorsTest passed\n";
