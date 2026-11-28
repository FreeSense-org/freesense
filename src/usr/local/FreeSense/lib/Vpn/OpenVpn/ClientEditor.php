<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

use Closure;
use DOMDocument;

/**
 * VPN > OpenVPN > Clients editor: the checks and the stored record of the pinned openvpn_client_save(). The user name
 * password and the proxy password are never sent to the browser: an empty password field keeps the stored one.
 */
final readonly class ClientEditor {
	public const array MODES = ['p2p_tls' => 'Peer to Peer ( SSL/TLS )', 'p2p_shared_key' => 'Peer to Peer ( Shared Key )'];
	public const array PROXY_AUTH = ['none' => 'none', 'basic' => 'basic', 'ntlm' => 'ntlm'];
	public const array EXIT_NOTIFY = ['none' => 'Disabled', '1' => 'Retry 1x', '2' => 'Retry 2x', '3' => 'Retry 3x', '4' => 'Retry 4x', '5' => 'Retry 5x'];
	public const array SECRETS = ['auth_pass', 'proxy_passwd'];

	/** @param Closure():string $keygen */
	public function __construct(private Closure $keygen) {}

	/** @return array<string,mixed> */
	public static function defaults(): array {
		return ['data_ciphers' => ['AES-256-GCM', 'AES-128-GCM', 'CHACHA20-POLY1305'], 'data_ciphers_fallback' => 'AES-256-CBC', 'autokey_enable' => true,
			'tlsauth_enable' => true, 'tlsauth_keydir' => 'default', 'autotls_enable' => true, 'interface' => 'wan', 'server_port' => '1194',
			'verbosity_level' => '1', 'digest' => 'SHA256', 'allow_compression' => 'no', 'compression' => '', 'exit_notify' => '1', 'remote_cert_tls' => true,
			'create_gw' => 'both', 'mode' => 'p2p_tls', 'protocol' => 'UDP4', 'dev_mode' => 'tun', 'tls_type' => 'auth', 'topology' => 'subnet',
			'proxy_authtype' => 'none', 'ping_method' => 'keepalive'];
	}

	/** @return array<string,mixed> */
	public static function values(OpenVpnEntry $c): array {
		$bools = ['auth-retry-none', 'passtos', 'udp_fast_io', 'route_no_pull', 'route_no_exec', 'dns_add'];
		$form = [];
		foreach ($c->values as $name => $value) {
			$form[$name] = in_array($name, $bools, true) ? $c->on($name) : $value;
		}
		unset($form['tls'], $form['shared_key'], $form['vpnid'], $form['auth_pass'], $form['proxy_passwd']);
		$form['has_auth_pass'] = $c->on('auth_pass');
		$form['has_proxy_passwd'] = $c->on('proxy_passwd');
		$form['has_tls_key'] = $c->value('tls') !== '';
		$form['has_shared_key'] = $c->value('shared_key') !== '';
		$form['disable'] = $c->has('disable');
		$form['remote_cert_tls'] = $c->has('remote_cert_tls');
		$form['interface'] = $c->value('interface') . ($c->value('ipaddr') !== '' ? '|' . $c->value('ipaddr') : '');
		$form['data_ciphers'] = explode(',', $c->has('data_ciphers') ? $c->value('data_ciphers') : ConfigWriter::DEFAULT_CIPHERS);
		$form['digest'] = $c->value('digest') !== '' ? $c->value('digest') : 'SHA256';
		$form['tlsauth_enable'] = $c->value('tls') !== '';
		$form['autotls_enable'] = false;
		$form['autokey_enable'] = false;
		$form['create_gw'] = $c->has('create_gw') ? $c->value('create_gw') : 'both';
		$form['verbosity_level'] = $c->has('verbosity_level') ? $c->value('verbosity_level') : '1';
		$form['inactive_seconds'] = $c->on('inactive_seconds') ? $c->value('inactive_seconds') : '0';
		return $form;
	}

	/** @return array<string,string|bool|null> */
	public function record(DOMDocument $document, EditorOptions $options, ?OpenVpnEntry $current, array $values, bool $advanced, array $aliases = []): array {
		$section = new OpenVpnSection($document);
		$f = new FieldRules($values, $aliases);
		$vpnid = $current?->vpnid() ?? 0;
		$mode = $f->text('mode');
		$custom = str_replace("\r\n", "\n", $f->text('custom_options'));
		if ($f->on('disable') && $vpnid !== 0 && $section->assigned('client', $vpnid)) {
			$f->fail('disable', 'Cannot disable an OpenVPN instance while the interface is assigned. Remove the interface assignment first.');
		}
		if (!$advanced && $custom !== ($current?->value('custom_options') ?? '')) {
			$f->fail('custom_options', 'This user does not have sufficient privileges to edit Advanced options on this instance.');
		}
		$f->choice('mode', self::MODES, 'The selected mode is not valid.', false);
		$f->choice('dev_mode', ServerEditor::DEV_MODES, 'The selected Device Mode is not valid.', false);
		$f->choice('protocol', ServerEditor::PROTOCOLS, 'The selected Protocol is not valid.', false);
		$interface = $f->text('interface');
		$storedInterface = $current === null ? null : $current->value('interface') . ($current->value('ipaddr') !== '' ? '|' . $current->value('ipaddr') : '');
		$f->check(array_key_exists($interface, $options->interfaces) || $interface === $storedInterface, 'interface', 'The selected Interface is not valid.');
		$ciphers = $options->crypto->ciphers();
		$f->check(array_key_exists($f->text('data_ciphers_fallback'), $ciphers), 'data_ciphers_fallback', 'The selected Fallback Data Encryption Algorithm is not valid.');
		$dataCiphers = $f->items('data_ciphers');
		if ($dataCiphers === []) {
			$f->fail('data_ciphers', 'The Data Encryption Algorithm list is not valid.');
		} elseif (strlen('data-ciphers ' . implode(',', $dataCiphers)) > 254) {
			$f->fail('data_ciphers', 'Too many Data Encryption Algorithms have been selected.');
		} elseif (array_diff($dataCiphers, array_keys($ciphers)) !== []) {
			$f->fail('data_ciphers', 'One or more of the selected Data Encryption Algorithms is not valid.');
		}
		[, $ip] = array_pad(explode('|', $interface, 2), 2, '');
		$six = str_contains($f->text('protocol'), '6');
		if (FieldRules::ip($ip, 4) && $six) {
			$f->fail('interface', 'Protocol and IP address families do not match. An IPv6 protocol and an IPv4 IP address cannot be selected.');
		} elseif (FieldRules::ip($ip, 6) && !$six) {
			$f->fail('interface', 'Protocol and IP address families do not match. An IPv4 protocol and an IPv6 IP address cannot be selected.');
		}
		$f->choice('digest', $options->crypto->digests(), 'The selected Auth Digest Algorithm is not valid.');
		$f->choice('allow_compression', ServerEditor::ALLOW_COMPRESSION, 'The selected Allow Compression value is not valid.');
		$f->choice('compression', ServerEditor::COMPRESSION, 'The selected Compression is not valid.');
		$tls = $mode !== 'p2p_shared_key';
		if ($tls) {
			$f->choice('caref', $options->authorities, 'The selected Peer Certificate Authority is not valid.');
			$f->choice('crlref', $options->revocations, 'The selected Peer Certificate Revocation List is not valid.');
			$f->choice('certref', $options->certificates, 'The selected Client Certificate is not valid.');
		}
		if ($f->text('local_port') !== '') {
			$f->port('local_port', 'Local port');
			$used = $section->portUsedBy($f->text('protocol'), explode('|', $interface)[0], $f->text('local_port'), $vpnid);
			if ($used !== 0 && $used !== $vpnid) {
				$f->fail('local_port', "The specified 'Local port' is in use. Please select another value");
			}
		}
		$f->host('server_addr', 'Server host or address');
		$f->port('server_port', 'Server port');
		$f->choice('topology', ServerEditor::TOPOLOGIES, "The field 'Topology' contains an invalid selection", false);
		// An empty password field keeps the stored password; "Remove the stored password" (NAME_clear) drops it.
		$secret = static fn(string $name): string => $f->text($name) !== '' ? $f->text($name) : ($f->on($name . '_clear') ? '' : ($current?->value($name) ?? ''));
		if ($f->text('proxy_addr') !== '') {
			$f->choice('proxy_authtype', self::PROXY_AUTH, 'The selected Proxy Authentication Type is not valid.');
			$f->host('proxy_addr', 'Proxy host or address');
			$f->port('proxy_port', 'Proxy port');
			if ($f->text('proxy_authtype') !== 'none' && ($f->text('proxy_user') === '' || $secret('proxy_passwd') === '')) {
				$f->fail('proxy_user', 'User name and password are required for proxy with authentication.');
			}
		}
		foreach (['tunnel_network' => 4, 'tunnel_networkv6' => 6] as $field => $family) {
			$f->tunnel($field, $family);
			$value = trim($f->text($field));
			if ($value !== '' && $value !== ($current?->value($field) ?? null) && $section->tunnelNetworkInUse($value)) {
				$f->fail($field, 'The submitted IPv' . $family . ' Tunnel Network is already in use.');
			}
		}
		$f->networks('remote_network', 'IPv4 Remote Network', 4);
		$f->networks('remote_networkv6', 'IPv6 Remote Network', 6);
		$shaper = $f->text('use_shaper');
		$f->check($shaper === '' || (is_numeric($shaper) && (float)$shaper > 0), 'use_shaper', 'The bandwidth limit must be a positive numeric value.');
		$sharedKey = '';
		if (!$tls) {
			if ($f->on('autokey_enable')) {
				$sharedKey = ($this->keygen)();
			} elseif ($f->text('shared_key') === '' && $current !== null && $current->value('shared_key') !== '') {
				$sharedKey = base64_decode($current->value('shared_key'), true) ?: '';
			} else {
				$f->staticKey('shared_key', "The field 'Shared Key' does not appear to be valid");
				$sharedKey = $f->text('shared_key');
			}
		}
		$tlsKey = '';
		if ($tls && $f->on('tlsauth_enable')) {
			if ($f->on('autotls_enable')) {
				$tlsKey = ($this->keygen)();
			} elseif ($f->text('tls') === '' && $current !== null && $current->value('tls') !== '') {
				$tlsKey = base64_decode($current->value('tls'), true) ?: '';
			} else {
				$f->staticKey('tls', "The field 'TLS Key' does not appear to be valid");
				$tlsKey = $f->text('tls');
			}
			$f->choice('tls_type', ServerEditor::TLS_MODES, "The field 'TLS Key Usage Mode' is not valid", false);
			$f->choice('tlsauth_keydir', ServerEditor::KEY_DIRECTIONS, 'The selected TLS Key Direction is not valid.');
		}
		$fallback = $f->text('data_ciphers_fallback');
		if (!$tls && (str_contains($fallback, 'GCM') || str_contains($fallback, 'CHACHA'))) {
			$f->fail('data_ciphers_fallback', 'AEAD Encryption Algorithms (GCM, CHACHA) cannot be used with Shared Key mode.');
		}
		if ($tls) {
			$f->check($f->text('caref') !== '', 'caref', 'The field Certificate Authority is required.');
			if ($f->text('certref') === '' && $f->text('auth_user') === '' && $secret('auth_pass') === '') {
				$f->fail('certref', 'If no Client Certificate is selected, a username and/or password must be entered.');
			}
		}
		$udp = strtolower(substr($f->text('protocol'), 0, 3)) === 'udp';
		if ($udp) {
			$f->choice('exit_notify', self::EXIT_NOTIFY, 'The Exit Notify value is invalid.', false);
			if ($f->on('udp_fast_io') && $shaper !== '') {
				$f->fail('udp_fast_io', 'Limit Outgoing Bandwidth is not compatible with UDP Fast I/O.');
			}
		}
		$f->choice('sndrcvbuf', ServerEditor::BUFFERS, 'The supplied Send/Receive Buffer size is invalid.');
		$f->choice('ping_method', ServerEditor::PING_METHODS, 'The supplied Ping Method is invalid.');
		$f->choice('ping_action', FieldRules::PING_ACTIONS, 'The supplied Ping Action is invalid.');
		foreach (['keepalive_interval' => 'Keepalive Interval', 'keepalive_timeout' => 'Keepalive Timeout', 'ping_seconds' => 'Ping Seconds',
			'ping_action_seconds' => 'Ping Restart or Exit Seconds', 'inactive_seconds' => 'Inactive Seconds'] as $field => $label) {
			$f->digits($field, "The supplied {$label} value is invalid.");
		}
		$f->choice('verbosity_level', ServerEditor::VERBOSITY, 'The selected Verbosity Level is not valid.');
		$f->choice('create_gw', ServerEditor::CREATE_GW, 'The selected Gateway creation option is not valid.');
		foreach (['auth_user', 'auth_pass', 'proxy_user', 'proxy_passwd'] as $field) {
			$f->check(preg_match('/[\x00-\x1F\x7F]/', $f->text($field)) !== 1, $field, 'Enter a value without line breaks or control characters.');
		}
		if (preg_match('/[\x00-\x09\x0B-\x1F\x7F]/', $custom) === 1) {
			$f->fail('custom_options', 'Custom options may not contain control characters.');
		}
		$f->throwIfAny();

		$record = [];
		foreach (['auth_user', 'auth_pass', 'proxy_user', 'proxy_passwd'] as $field) {
			$value = in_array($field, self::SECRETS, true) ? $secret($field) : $f->text($field);
			if ($value !== '') {
				$record[$field] = $value;
			}
		}
		[$role, $address] = array_pad(explode('|', $interface, 2), 2, '');
		$record['vpnid'] = (string)($vpnid !== 0 ? $vpnid : $section->nextVpnid());
		if ($f->on('disable')) {
			$record['disable'] = true;
		}
		$record += ['protocol' => $f->text('protocol'), 'dev_mode' => $f->text('dev_mode'), 'interface' => $role, 'ipaddr' => $address,
			'local_port' => $f->text('local_port'), 'server_addr' => trim($f->text('server_addr')), 'server_port' => $f->text('server_port'),
			'proxy_addr' => $f->text('proxy_addr'), 'proxy_port' => $f->text('proxy_port'), 'proxy_authtype' => $f->text('proxy_authtype'),
			'description' => $f->text('description'), 'mode' => $mode, 'topology' => $f->text('topology'), 'custom_options' => $custom];
		if ($tls) {
			$record += ['caref' => $f->text('caref'), 'certref' => $f->text('certref'), 'crlref' => $f->text('crlref')];
			if ($f->on('tlsauth_enable')) {
				$record += ['tls' => base64_encode($tlsKey), 'tls_type' => $f->text('tls_type'), 'tlsauth_keydir' => $f->text('tlsauth_keydir')];
			}
			if ($f->on('remote_cert_tls')) {
				$record['remote_cert_tls'] = true;
			}
		} else {
			$record['shared_key'] = base64_encode($sharedKey);
		}
		$record['digest'] = $f->text('digest');
		$record['tunnel_network'] = TunnelMath::fix($f->text('tunnel_network'));
		$record['tunnel_networkv6'] = TunnelMath::fix($f->text('tunnel_networkv6'));
		$record += ['remote_network' => $f->text('remote_network'), 'remote_networkv6' => $f->text('remote_networkv6'), 'use_shaper' => $shaper,
			'allow_compression' => $f->text('allow_compression'), 'compression' => $f->text('compression'), 'auth-retry-none' => $f->yes('auth-retry-none'),
			'passtos' => $f->yes('passtos'), 'udp_fast_io' => $udp ? $f->yes('udp_fast_io') : '', 'exit_notify' => $udp && $f->text('exit_notify') !== 'none' ? $f->text('exit_notify') : '',
			'sndrcvbuf' => $f->text('sndrcvbuf'), 'route_no_pull' => $f->yes('route_no_pull'), 'route_no_exec' => $f->yes('route_no_exec'),
			'dns_add' => $f->yes('dns_add'), 'verbosity_level' => $f->text('verbosity_level'), 'create_gw' => $f->text('create_gw')];
		if ($dataCiphers !== []) {
			$record['data_ciphers'] = implode(',', $dataCiphers);
		}
		$record += ['data_ciphers_fallback' => $fallback, 'ping_method' => $f->text('ping_method'), 'keepalive_interval' => $f->text('keepalive_interval'),
			'keepalive_timeout' => $f->text('keepalive_timeout'), 'ping_seconds' => $f->text('ping_seconds'), 'ping_action' => $f->text('ping_action'),
			'ping_action_seconds' => $f->text('ping_action_seconds'), 'inactive_seconds' => $f->text('inactive_seconds')];
		return $record;
	}
}
