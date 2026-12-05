<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Http\Certificates\CertificateCommand;
use FreeSense\Http\OpenVpn\OpenVpnWizardForm;
use FreeSense\Http\OpenVpn\OpenVpnWizardPage;
use FreeSense\Http\PageCatalog;
use FreeSense\Vpn\OpenVpn\EditorErrors;
use FreeSense\Vpn\OpenVpn\OpenVpnSection;
use FreeSense\Vpn\OpenVpn\ServerWizard;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

// Every key and certificate is generated here and discarded; no value is printed.
function wizCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function wizRefused(callable $run): array {
	try {
		$run();
	} catch (EditorErrors $errors) {
		return $errors->errors;
	}
	throw new RuntimeException('Expected refused wizard fields.');
}

$dir = sys_get_temp_dir() . '/fs20-ovpn-wizard-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$store->save('<freesense format="2.0"><system><hostname>fw</hostname></system><interfaces><wan><enable/><if>em0</if><ipaddr>203.0.113.2</ipaddr><subnet>24</subnet></wan>'
		. '<lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces></freesense>');
	$keygen = static fn(): string => "-----BEGIN OpenVPN Static key V1-----\nsynthetic\n-----END OpenVPN Static key V1-----\n";
	$all = static fn(ApiPermission $permission): bool => true;
	$none = static fn(ApiPermission $permission): bool => false;
	$wizard = new ServerWizard($store, $keygen, CertificateCommand::standard(), 1_800_000_000);
	$base = ['revision' => (new OpenVpnSection($store->document()))->revision(), 'authtype' => 'local', 'ca_choice' => 'new', 'cert_choice' => 'new',
		'ca_descr' => 'Wizard CA', 'ca_keytype' => 'ECDSA', 'ca_ecname' => 'prime256v1', 'ca_digest_alg' => 'sha256', 'ca_lifetime' => 3650,
		'cert_descr' => 'Wizard server', 'cert_keytype' => 'ECDSA', 'cert_ecname' => 'prime256v1', 'cert_digest_alg' => 'sha256', 'cert_lifetime' => 398,
		'protocol' => 'UDP4', 'interface' => 'wan', 'local_port' => '1194', 'description' => 'Road warriors', 'tunnel_network' => '10.0.8.0/24',
		'data_ciphers' => ['AES-256-GCM'], 'data_ciphers_fallback' => 'AES-256-CBC', 'digest' => 'SHA256', 'dh_length' => '2048', 'topology' => 'subnet',
		'tlsauth_enable' => true, 'autotls_enable' => true, 'rule_clients' => true, 'rule_tunnel' => true];

	// Registration: one write command on its own page; the revision is required and the request fits its budget.
	$schema = OpenVpnWizardForm::Run->schema();
	wizCheck(OpenVpnWizardForm::Run->permission() === ApiPermission::EditOpenVpnWizard && $schema['path'] === '/api/v1/vpn/openvpn/wizards'
		&& $schema['maxRequestBytes'] > 0 && $schema['fields']['revision']['required'] === true && ApiPermission::OpenVpnWizard->value === 'vpn.openvpn.wizard', 'Registration.');
	wizCheck(array_any(PageCatalog::standard()->pages, static fn($page): bool => $page->id === 'vpn-openvpn-wizard' && $page->readGrant === ApiPermission::OpenVpnWizard),
		'The page is registered with its read grant.');

	// Page data: the choices and defaults, never a key.
	$page = (new OpenVpnWizardPage())->read($store, $store->document(), OpenVpnWizardForm::PAGE)->packet()['body']['data'];
	wizCheck($page['revision'] === $base['revision'] && $page['defaults']['local_port'] === '1194' && isset($page['labels']['authTypes']['local'])
		&& isset($page['options']['backends']), 'The page offers the choices.');

	// Refusals before anything is written.
	wizCheck(isset(wizRefused(fn() => $wizard->run($store->document(), $none, $base, true, []))['ca_choice']), 'Creating an authority needs its grant.');
	wizCheck(isset(wizRefused(fn() => $wizard->run($store->document(), $all, ['tunnel_network' => ''] + $base, true, []))['tunnel_network']), 'A tunnel network is required.');
	try {
		$wizard->run($store->document(), $all, ['revision' => str_repeat('0', 64)] + $base, true, []);
		throw new RuntimeException('A stale revision was accepted.');
	} catch (DomainException) {
	}

	// A full run in one transaction: authority, certificate, server and both rules.
	$result = $store->editDocument(static fn(DOMDocument $document): array => $wizard->run($document, $all, $base, true, []));
	$document = $store->document();
	$section = new OpenVpnSection($document);
	$server = $section->find('server', $result['vpnid']);
	wizCheck($server !== null && $server->value('mode') === 'server_tls_user' && $server->value('authmode') === 'Local Database'
		&& $server->value('interface') === 'wan' && $server->value('local_port') === '1194' && $server->value('description') === 'Road warriors'
		&& $server->value('caref') === $result['caref'] && $server->value('certref') === $result['certref'] && $server->value('tunnel_network') === '10.0.8.0/24'
		&& $server->value('dev_mode') === 'tun' && $server->value('tls') !== '', 'The server is stored as the 1.2 wizard stores it.');
	wizCheck($document->getElementsByTagName('ca')->length === 1 && $document->getElementsByTagName('cert')->length === 1 && $result['rules'] === 2, 'One authority, one certificate, two rules.');
	$rules = StoredPolicy::fromDocument($document)['rules'];
	$ours = array_values(array_filter($rules, static fn(array $rule): bool => ($rule['description'] ?? '') === 'OpenVPN Road warriors wizard'));
	wizCheck(count($ours) === 2 && $ours[0]['interface'] === 'wan' && $ours[0]['destination'] === 'address:wan' && $ours[0]['protocol'] === 'udp'
		&& $ours[0]['destination_port'] === 1194 && $ours[1]['interface'] === 'openvpn' && $ours[1]['destination'] === 'any', 'The two rules: ' . json_encode($ours));

	// A second run chooses the stored authority and certificate; a multihome protocol makes one rule for both families; a port clash is refused.
	$second = ['revision' => $section->revision(), 'ca_choice' => 'existing', 'caref' => $result['caref'], 'cert_choice' => 'existing', 'certref' => $result['certref'],
		'local_port' => '1195', 'protocol' => 'TCP', 'tunnel_network' => '10.0.9.0/24', 'description' => 'Second', 'rule_tunnel' => false] + $base;
	$wanOnly = static fn(ApiPermission $permission, ?string $role = null): bool => $permission !== ApiPermission::EditRules || $role === 'wan';
	$lanOnly = static fn(ApiPermission $permission, ?string $role = null): bool => $permission !== ApiPermission::EditRules || $role === 'lan';
	wizCheck(isset(wizRefused(fn() => $store->editDocument(fn($d) => $wizard->run($d, $lanOnly, $second, true, [])))['rule_clients']), 'A LAN writer cannot add the WAN rule.');
	wizCheck(isset(wizRefused(fn() => $store->editDocument(fn($d) => $wizard->run($d, $wanOnly, ['rule_tunnel' => true] + $second, true, [])))['rule_tunnel']), 'A WAN writer cannot add an OpenVPN rule.');
	$next = $store->editDocument(static fn(DOMDocument $document): array => $wizard->run($document, $all, $second, true, []));
	wizCheck($next['vpnid'] !== $result['vpnid'] && $next['caref'] === $result['caref'] && $next['rules'] === 1, 'The second run reuses the PKI.');
	$family = array_values(array_filter(StoredPolicy::fromDocument($store->document())['rules'], static fn(array $rule): bool => ($rule['description'] ?? '') === 'OpenVPN Second wizard'));
	wizCheck(count($family) === 1 && ($family[0]['family'] ?? '') === 'inet46' && $family[0]['protocol'] === 'tcp', 'A multihome server gets one IPv4+IPv6 rule.');
	$clash = ['revision' => (new OpenVpnSection($store->document()))->revision(), 'tunnel_network' => '10.0.10.0/24'] + $second;
	wizCheck(isset(wizRefused(fn() => $store->editDocument(static fn(DOMDocument $document): array => $wizard->run($document, $all, $clash, true, [])))['local_port']), 'A used port is refused.');
	wizCheck(count((new OpenVpnSection($store->document()))->entries('server')) === 2, 'A refused run writes nothing.');

	// A new LDAP server is saved by the Authentication Servers rules and used by the new server (the pinned "Add new LDAP server" step).
	$reuse = ['ca_choice' => 'existing', 'caref' => $result['caref'], 'cert_choice' => 'existing', 'certref' => $result['certref'], 'rule_tunnel' => false,
		'rule_clients' => false];
	$ldap = static fn(array $extra = []): array => $extra + ['revision' => (new OpenVpnSection($store->document()))->revision(), 'authtype' => 'ldap', 'authserver_choice' => 'new',
		'authserver_name' => 'Corp LDAP', 'ldap_host' => 'ldap.example.test', 'ldapauthcontainers' => 'CN=Users;DC=example,DC=test', 'ldap_basedn' => 'DC=example,DC=test',
		'local_port' => '1196', 'tunnel_network' => '10.0.11.0/24', 'description' => 'LDAP VPN'] + $reuse + $base;
	wizCheck(isset(wizRefused(fn() => $wizard->run($store->document(), $none, $ldap(), true, []))['authserver_choice']), 'Creating an authentication server needs its grant.');
	wizCheck(isset(wizRefused(fn() => $wizard->run($store->document(), $all, $ldap(['ldap_host' => '']), true, []))['ldap_host']), 'A host is required.');
	wizCheck(isset(wizRefused(fn() => $wizard->run($store->document(), $all, $ldap(['ldapauthcontainers' => '']), true, []))['ldapauthcontainers']), 'A container is required.');
	wizCheck(count((new FreeSense\Auth\Servers\AuthServers(new FreeSense\Auth\Servers\ConfiguredCaRefids()))->all($store->document())) === 0, 'Refusals create no server.');
	$made = $store->editDocument(static fn(DOMDocument $document): array => $wizard->run($document, $all, $ldap(), true, []));
	$servers = new FreeSense\Auth\Servers\AuthServers(new FreeSense\Auth\Servers\ConfiguredCaRefids());
	$saved = $servers->find($store->document(), 'Corp LDAP');
	wizCheck($saved !== null && $saved->type() === 'ldap' && $saved->text('host') === 'ldap.example.test' && $saved->text('ldap_port') === '389'
		&& $saved->text('ldap_urltype') === 'Standard TCP' && $saved->text('ldap_scope') === 'subtree' && $saved->text('ldap_protver') === '3' && $saved->text('ldap_timeout') === '25'
		&& $saved->text('ldap_authcn') === 'CN=Users;DC=example,DC=test' && $saved->text('ldap_attr_user') === 'cn' && $saved->text('ldap_binddn') === '', 'The LDAP server has the pinned defaults.');
	$server = (new OpenVpnSection($store->document()))->find('server', $made['vpnid']);
	wizCheck($server !== null && $server->value('mode') === 'server_user' && $server->value('authmode') === 'Corp LDAP', 'The server checks users against the new LDAP server.');
	wizCheck(isset(wizRefused(fn() => $wizard->run($store->document(), $all, $ldap(['local_port' => '1197']), true, []))['authserver_name']), 'The name of a server is used once.');
	foreach (['Corp LDAP', 'Local Database'] as $wrong) {
		$request = $ldap(['authserver_choice' => 'existing', 'authtype' => 'radius', 'authserver' => $wrong]);
		wizCheck(isset(wizRefused(fn() => $wizard->run($store->document(), $all, $request, true, []))['authserver']), 'A RADIUS server must use a RADIUS backend.');
	}
	// An existing server is chosen by name; a new RADIUS server needs its secret and takes the pinned port and service.
	$chosen = $store->editDocument(static fn(DOMDocument $document): array => $wizard->run($document, $all, $ldap(['authserver_choice' => 'existing', 'authserver' => 'Corp LDAP',
		'local_port' => '1197', 'tunnel_network' => '10.0.12.0/24', 'description' => 'LDAP again']), true, []));
	wizCheck((new OpenVpnSection($store->document()))->find('server', $chosen['vpnid'])?->value('authmode') === 'Corp LDAP'
		&& count($servers->all($store->document())) === 1, 'An existing server is reused.');
	$radius = static fn(array $extra = []): array => $extra + ['revision' => (new OpenVpnSection($store->document()))->revision(), 'authtype' => 'radius', 'authserver_choice' => 'new',
		'authserver_name' => 'Corp RADIUS', 'radius_host' => '192.0.2.50', 'radius_auth_port' => 1812, 'radius_secret' => 'synthetic-secret',
		'local_port' => '1198', 'tunnel_network' => '10.0.13.0/24', 'description' => 'RADIUS VPN'] + $reuse + $base;
	wizCheck(isset(wizRefused(fn() => $wizard->run($store->document(), $all, $radius(['radius_secret' => '']), true, []))['radius_secret']), 'A shared secret is required.');
	$viaRadius = $store->editDocument(static fn(DOMDocument $document): array => $wizard->run($document, $all, $radius(), true, []));
	$saved = $servers->find($store->document(), 'Corp RADIUS');
	wizCheck($saved !== null && $saved->type() === 'radius' && $saved->text('host') === '192.0.2.50' && $saved->text('radius_auth_port') === '1812'
		&& $saved->text('radius_acct_port') === '' && $saved->text('radius_protocol') === 'MSCHAPv2'
		&& (new OpenVpnSection($store->document()))->find('server', $viaRadius['vpnid'])?->value('authmode') === 'Corp RADIUS', 'The RADIUS server authenticates only.');
	// The request schema carries the new fields, checked by the rules of the Authentication Servers page; the page offers the choices.
	$schema = OpenVpnWizardForm::Run->schema();
	wizCheck(isset($schema['fields']['authserver_choice'], $schema['fields']['ldap_host'], $schema['fields']['radius_secret'], $schema['fields']['ldapauthcontainers'])
		&& $schema['fields']['radius_secret']['required'] === false && ($schema['fields']['radius_secret']['sensitive'] ?? false) === true
		&& $schema['fields']['ldap_port']['max'] === 65535, 'The schema takes the fields of a new server.');
	$offer = (new OpenVpnWizardPage())->read($store, $store->document(), OpenVpnWizardForm::PAGE)->packet()['body']['data']['options'];
	$types = (array)$offer['backendTypes'];
	wizCheck(($types['Corp LDAP'] ?? '') === 'ldap' && ($types['Corp RADIUS'] ?? '') === 'radius' && isset($offer['peerAuthorities']['global'])
		&& in_array('SSL/TLS Encrypted', $offer['transports'], true), 'The page lists the servers by type and the choices of a new one.');
} finally {
	foreach (glob($dir . '/*') ?: [] as $file) {
		unlink($file);
	}
	rmdir($dir);
}
echo "OpenVpnWizardTest: ok\n";
