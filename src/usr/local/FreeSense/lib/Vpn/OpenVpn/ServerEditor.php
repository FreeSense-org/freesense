<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

use Closure;
use DOMDocument;

/**
 * VPN > OpenVPN > Servers editor: the checks and the stored record of the pinned openvpn_server_save(), with the same
 * element names, values and order. A new server gets the next vpnid; the static keys are generated when "Automatically
 * generate" is on. Returns the stored record; the caller saves it and reconciles the instance.
 */
final readonly class ServerEditor {
	public const array MODES = ['p2p_tls' => 'Peer to Peer ( SSL/TLS )', 'p2p_shared_key' => 'Peer to Peer ( Shared Key )',
		'server_tls' => 'Remote Access ( SSL/TLS )', 'server_user' => 'Remote Access ( User Auth )', 'server_tls_user' => 'Remote Access ( SSL/TLS + User Auth )'];
	public const array PROTOCOLS = ['UDP4' => 'UDP on IPv4 only', 'UDP6' => 'UDP on IPv6 only', 'TCP4' => 'TCP on IPv4 only', 'TCP6' => 'TCP on IPv6 only',
		'UDP' => 'UDP IPv4 and IPv6 on all interfaces (multihome)', 'TCP' => 'TCP IPv4 and IPv6 on all interfaces (multihome)'];
	public const array DEV_MODES = ['tun' => 'tun - Layer 3 Tunnel Mode', 'tap' => 'tap - Layer 2 Tap Mode'];
	public const array TOPOLOGIES = ['subnet' => 'Subnet -- One IP address per client in a common subnet', 'net30' => 'net30 -- Isolated /30 network per client'];
	public const array TLS_MODES = ['auth' => 'TLS Authentication', 'crypt' => 'TLS Encryption and Authentication'];
	public const array KEY_DIRECTIONS = ['default' => 'Use default direction', '0' => 'Direction 0', '1' => 'Direction 1', '2' => 'Both directions'];
	public const array DH_LENGTHS = ['2048' => '2048 bit', '3072' => '3072 bit', '4096' => '4096 bit', '6144' => '6144 bit', '8192' => '8192 bit', 'none' => 'ECDH Only'];
	public const array CERT_DEPTHS = ['' => 'Do Not Check', '1' => 'One (Client+Server)', '2' => 'Two (Client+Intermediate+Server)',
		'3' => 'Three (Client+2xIntermediate+Server)', '4' => 'Four (Client+3xIntermediate+Server)', '5' => 'Five (Client+4xIntermediate+Server)'];
	public const array ALLOW_COMPRESSION = ['asym' => 'Decompress incoming, do not compress outgoing (Asymmetric)',
		'no' => 'Refuse any non-stub compression (Most secure)', 'yes' => 'Compress packets (WARNING: Potentially dangerous!)'];
	public const array COMPRESSION = ['' => 'Disable Compression [Omit Preference]', 'none' => 'Disable Compression, retain compression packet framing [compress]',
		'stub' => 'Enable Compression (stub) [compress stub]', 'stub-v2' => 'Enable Compression (stub v2) [compress stub-v2]',
		'lz4' => 'LZ4 Compression [compress lz4]', 'lz4-v2' => 'LZ4 Compression v2 [compress lz4-v2]',
		'lzo' => 'LZO Compression [compress lzo, equivalent to comp-lzo yes for compatibility]',
		'noadapt' => 'Omit Preference, + Disable Adaptive LZO Compression [Legacy style, comp-noadapt]',
		'adaptive' => 'Adaptive LZO Compression [Legacy style, comp-lzo adaptive]', 'yes' => 'LZO Compression [Legacy style, comp-lzo yes]',
		'no' => 'No LZO Compression [Legacy style, comp-lzo no]'];
	public const array PING_METHODS = ['keepalive' => 'keepalive -- Use keepalive helper to define ping configuration',
		'ping' => 'ping -- Define ping/ping-exit/ping-restart manually'];
	public const array EXIT_NOTIFY = ['none' => 'Disabled', '1' => 'Reconnect to this server / Retry once', '2' => 'Reconnect to next server / Retry twice'];
	public const array VERBOSITY = ['0' => 'none', '1' => 'default', '2' => '2', '3' => '3 (recommended)', '4' => '4', '5' => '5', '6' => '6', '7' => '7',
		'8' => '8', '9' => '9', '10' => '10', '11' => '11'];
	public const array CREATE_GW = ['both' => 'Both', 'v4only' => 'IPv4 only', 'v6only' => 'IPv6 only'];
	public const array BUFFERS = ['' => 'Default', '65536' => '64 KiB', '131072' => '128 KiB', '262144' => '256 KiB', '524288' => '512 KiB',
		'1048576' => '1 MiB', '2097152' => '2 MiB'];

	/** @param Closure():string $keygen returns a new OpenVPN static key */
	public function __construct(private Closure $keygen) {}

	/** The values of a new server's form (openvpn_server_form 'new'). @return array<string,mixed> */
	public static function defaults(OpenVpnSection $section): array {
		return ['data_ciphers' => ['AES-256-GCM', 'AES-128-GCM', 'CHACHA20-POLY1305'], 'data_ciphers_fallback' => 'AES-256-CBC', 'autokey_enable' => true,
			'tlsauth_enable' => true, 'tlsauth_keydir' => 'default', 'autotls_enable' => true, 'dh_length' => '2048', 'dev_mode' => 'tun', 'interface' => 'wan',
			'local_port' => (string)$section->nextPort('UDP'), 'cert_depth' => '1', 'create_gw' => 'both', 'verbosity_level' => '1', 'digest' => 'SHA256',
			'allow_compression' => 'no', 'compression' => '', 'inactive_seconds' => '300', 'exit_notify' => '1', 'remote_cert_tls' => true,
			'mode' => 'p2p_tls', 'protocol' => 'UDP4', 'tls_type' => 'auth', 'topology' => 'subnet', 'ping_method' => 'keepalive', 'username_as_common_name' => true];
	}

	/** The form values of a stored server (openvpn_server_form 'edit'); keys are never sent back. @return array<string,mixed> */
	public static function values(OpenVpnEntry $s): array {
		$values = $s->values;
		$bools = ['gwredir', 'gwredir6', 'compression_push', 'passtos', 'client2client', 'dynamic_ip', 'serverbridge_dhcp', 'serverbridge_routegateway',
			'push_blockoutsidedns', 'push_register_dns', 'udp_fast_io', 'netbios_enable', 'ping_push', 'ping_action_push', 'strictusercn'];
		$form = [];
		foreach ($values as $name => $value) {
			$form[$name] = in_array($name, $bools, true) ? $s->on($name) : $value;
		}
		unset($form['tls'], $form['shared_key'], $form['vpnid']);
		$form['disable'] = $s->has('disable');
		$form['duplicate_cn'] = $s->has('duplicate_cn');
		$form['remote_cert_tls'] = $s->has('remote_cert_tls');
		$form['ocspcheck'] = $s->has('ocspcheck');
		$form['interface'] = $s->value('interface') . ($s->value('ipaddr') !== '' ? '|' . $s->value('ipaddr') : '');
		$form['data_ciphers'] = explode(',', $s->has('data_ciphers') ? $s->value('data_ciphers') : ConfigWriter::DEFAULT_CIPHERS);
		$form['authmode'] = $s->value('authmode') === '' ? [] : explode(',', $s->value('authmode'));
		$form['digest'] = $s->value('digest') !== '' ? $s->value('digest') : 'SHA256';
		$form['cert_depth'] = $s->has('cert_depth') ? $s->value('cert_depth') : '1';
		$form['tlsauth_enable'] = $s->value('tls') !== '';
		$form['autotls_enable'] = false;
		$form['autokey_enable'] = $s->value('mode') === 'p2p_shared_key' && $s->value('shared_key') === '';
		$form['dns_domain_enable'] = $s->on('dns_domain');
		$form['dns_server_enable'] = $s->on('dns_server1') || $s->on('dns_server2') || $s->on('dns_server3') || $s->on('dns_server4');
		$form['ntp_server_enable'] = $s->on('ntp_server1') || $s->on('ntp_server2');
		$form['wins_server_enable'] = $s->on('wins_server1') || $s->on('wins_server2');
		$form['nbdd_server_enable'] = $s->on('nbdd_server1') || $s->on('nbdd_server2');
		$form['create_gw'] = $s->has('create_gw') ? $s->value('create_gw') : 'both';
		$form['verbosity_level'] = $s->has('verbosity_level') ? $s->value('verbosity_level') : '1';
		$form['username_as_common_name'] = $s->value('username_as_common_name') !== 'disabled';
		$form['inactive_seconds'] = $s->on('inactive_seconds') ? $s->value('inactive_seconds') : '0';
		$form['has_tls_key'] = $s->value('tls') !== '';
		$form['has_shared_key'] = $s->value('shared_key') !== '';
		return $form;
	}

	/**
	 * @param array<string,mixed> $values the submitted form
	 * @param bool $advanced the operator holds "OpenVPN: Servers Edit Advanced" (or is an administrator)
	 * @return array<string,string|bool|null> the stored record
	 */
	public function record(DOMDocument $document, EditorOptions $options, ?OpenVpnEntry $current, array $values, bool $advanced, array $aliases = []): array {
		$section = new OpenVpnSection($document);
		$f = new FieldRules($values, $aliases);
		$vpnid = $current?->vpnid() ?? 0;
		$mode = $f->text('mode');
		$custom = str_replace("\r\n", "\n", $f->text('custom_options'));
		if ($f->on('disable') && $vpnid !== 0 && $section->assigned('server', $vpnid)) {
			$f->fail('disable', 'Cannot disable an OpenVPN instance while the interface is assigned. Remove the interface assignment first.');
		}
		if (!$advanced && $custom !== ($current?->value('custom_options') ?? '')) {
			$f->fail('custom_options', 'This user does not have sufficient privileges to edit Advanced options on this instance.');
		}
		$f->choice('mode', self::MODES, 'The selected Server Mode is not valid.', false);
		$f->choice('dev_mode', self::DEV_MODES, 'The selected Device Mode is not valid.', false);
		$f->choice('protocol', self::PROTOCOLS, 'The selected Protocol is not valid.', false);
		$interface = $f->text('interface');
		$storedInterface = $current === null ? null : $current->value('interface') . ($current->value('ipaddr') !== '' ? '|' . $current->value('ipaddr') : '');
		$f->check(array_key_exists($interface, $options->interfaces) || $interface === $storedInterface, 'interface', 'The selected Interface is not valid.');
		$f->choice('ecdh_curve', $options->crypto->curves(), 'The selected ECDH Curve is not valid.');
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
		$f->choice('digest', $options->crypto->digests(), 'The selected Auth Digest Algorithm is not valid.');
		$f->choice('cert_depth', self::CERT_DEPTHS, 'The selected Certificate Depth is not valid.');
		[, $ip] = array_pad(explode('|', $interface, 2), 2, '');
		$six = str_contains($f->text('protocol'), '6');
		if (FieldRules::ip($ip, 4) && $six) {
			$f->fail('interface', 'Protocol and IP address families do not match. An IPv6 protocol and an IPv4 IP address cannot be selected.');
		} elseif (FieldRules::ip($ip, 6) && !$six) {
			$f->fail('interface', 'Protocol and IP address families do not match. An IPv4 protocol and an IPv6 IP address cannot be selected.');
		}
		$tls = $mode !== 'p2p_shared_key';
		if ($tls) {
			$f->choice('caref', $options->authorities, 'The selected Peer Certificate Authority is not valid.');
			$f->choice('crlref', $options->revocations, 'The selected Peer Certificate Revocation List is not valid.');
			$f->choice('certref', $options->certificates, 'The selected Server Certificate is not valid.');
		}
		$authmode = $f->items('authmode');
		$userAuth = in_array($mode, ['server_user', 'server_tls_user'], true);
		if ($userAuth && $authmode === []) {
			$f->fail('authmode', 'A Backend for Authentication must be selected if the server mode requires User Auth.');
		}
		if (array_diff($authmode, array_keys($options->authServers)) !== []) {
			$f->fail('authmode', 'A valid Backend for Authentication must be selected.');
		}
		$f->port('local_port', 'Local port', 1);
		foreach (['tunnel_network' => 4, 'tunnel_networkv6' => 6] as $field => $family) {
			$f->tunnel($field, $family);
			$value = trim($f->text($field));
			if ($value !== '' && $value !== ($current?->value($field) ?? null) && $section->tunnelNetworkInUse($value)) {
				$f->fail($field, 'The submitted IPv' . $family . ' Tunnel Network is already in use.');
			}
		}
		if ($f->text('tunnel_track6_interface') !== '' && $f->text('tunnel_track6_prefix_id') !== '') {
			$f->check(ctype_xdigit($f->text('tunnel_track6_prefix_id')), 'tunnel_track6_prefix_id', 'A valid hexadecimal number must be entered for the IPv6 prefix ID.');
		}
		$f->networks('remote_network', 'IPv4 Remote Network', 4);
		$f->networks('remote_networkv6', 'IPv6 Remote Network', 6);
		$f->networks('local_network', 'IPv4 Local Network', 4);
		$f->networks('local_networkv6', 'IPv6 Local Network', 6);
		$f->choice('allow_compression', self::ALLOW_COMPRESSION, 'The selected Allow Compression value is not valid.');
		$f->choice('compression', self::COMPRESSION, 'The selected Compression is not valid.');
		$used = $section->portUsedBy($f->text('protocol'), explode('|', $interface)[0], $f->text('local_port'), $vpnid);
		if ($used !== 0 && $used !== $vpnid) {
			$f->fail('local_port', "The specified 'Local port' is in use. Please select another value");
		}
		$sharedKey = $f->text('shared_key');
		if (!$tls) {
			if ($f->on('autokey_enable')) {
				$sharedKey = ($this->keygen)();
			} elseif ($sharedKey === '' && $current?->value('shared_key') !== '' && $current !== null) {
				$sharedKey = base64_decode($current->value('shared_key'), true) ?: '';
			} else {
				$f->staticKey('shared_key', "The field 'Shared Key' does not appear to be valid");
			}
		}
		$tlsKey = $f->text('tls');
		if ($tls && $f->on('tlsauth_enable')) {
			if ($f->on('autotls_enable')) {
				$tlsKey = ($this->keygen)();
			} elseif ($tlsKey === '' && $current !== null && $current->value('tls') !== '') {
				$tlsKey = base64_decode($current->value('tls'), true) ?: '';
			} else {
				$f->staticKey('tls', "The field 'TLS Key' does not appear to be valid");
			}
			$f->choice('tls_type', self::TLS_MODES, "The field 'TLS Key Usage Mode' is not valid", false);
			$f->choice('tlsauth_keydir', self::KEY_DIRECTIONS, 'The selected TLS Key Direction is not valid.');
		}
		$f->pushedOptions();
		$f->digits('maxclients', "The field 'Concurrent connections' must be numeric.");
		$f->digits('connlimit', "The field 'Duplicate Connection Limit' must be numeric.");
		$f->choice('topology', self::TOPOLOGIES, "The field 'Topology' contains an invalid selection", false);
		if ($tls) {
			$f->check(trim($f->text('certref')) !== '', 'certref', 'The selected certificate is not valid');
			$f->choice('dh_length', self::DH_LENGTHS, 'The specified DH Parameter length is invalid or the DH file does not exist.');
			$f->check($f->text('caref') !== '', 'caref', 'The field Certificate Authority is required.');
		}
		$fallback = $f->text('data_ciphers_fallback');
		if (!$tls && (str_contains($fallback, 'GCM') || str_contains($fallback, 'CHACHA'))) {
			$f->fail('data_ciphers_fallback', 'AEAD Encryption Algorithms (GCM, CHACHA) cannot be used with Shared Key mode.');
		}
		if ($f->text('dev_mode') === 'tap') {
			$bridge = $f->text('serverbridge_interface');
			if ($bridge !== '' && !array_key_exists($bridge, $options->bridges)) {
				$f->fail('serverbridge_interface', 'The selected Server Bridge Interface is not valid.');
			} elseif ($bridge === '' && $f->text('tunnel_network') === '' && $f->text('tunnel_networkv6') === '') {
				$f->fail('tunnel_network', 'TAP server mode requires an IPv4/IPv6 Tunnel Network or Bridge Interface to work.');
			}
			if ($f->on('serverbridge_dhcp') && $f->text('tunnel_network') !== '') {
				$f->fail('serverbridge_dhcp', 'Using a tunnel network and server bridge settings together is not allowed.');
			}
			if ($f->on('serverbridge_dhcp') && $f->on('serverbridge_routegateway') && ($bridge === '' || $bridge === 'none')) {
				$f->fail('serverbridge_routegateway', 'Bridge Route Gateway requires a valid Bridge Interface.');
			}
			$start = $f->text('serverbridge_dhcp_start');
			$end = $f->text('serverbridge_dhcp_end');
			if (($start === '') !== ($end === '')) {
				$f->fail('serverbridge_dhcp_start', 'Server Bridge DHCP Start and End must both be empty, or defined.');
			}
			$f->ipAddress('serverbridge_dhcp_start', 'Server Bridge DHCP Start must be an IPv4 address.', 4);
			$f->ipAddress('serverbridge_dhcp_end', 'Server Bridge DHCP End must be an IPv4 address.', 4);
			if (FieldRules::ip($start, 4) && FieldRules::ip($end, 4) && ip2long($start) > ip2long($end)) {
				$f->fail('serverbridge_dhcp_end', 'The Server Bridge DHCP range is invalid (start higher than end).');
			}
		}
		$udp = strtolower(substr($f->text('protocol'), 0, 3)) === 'udp';
		if ($udp) {
			$f->choice('exit_notify', self::EXIT_NOTIFY, 'The Exit Notify value is invalid.', false);
		}
		$f->choice('sndrcvbuf', self::BUFFERS, 'The supplied Send/Receive Buffer size is invalid.');
		$f->choice('ping_method', self::PING_METHODS, 'The supplied Ping Method is invalid.');
		$f->choice('ping_action', FieldRules::PING_ACTIONS, 'The supplied Ping Action is invalid.');
		foreach (['keepalive_interval' => 'Keepalive Interval', 'keepalive_timeout' => 'Keepalive Timeout', 'ping_seconds' => 'Ping Seconds',
			'ping_action_seconds' => 'Ping Restart or Exit Seconds', 'inactive_seconds' => 'Inactive Seconds'] as $field => $label) {
			$f->digits($field, "The supplied {$label} value is invalid.");
		}
		if ($f->text('ocspurl') !== '') {
			$f->check(preg_match('#\Ahttps?://[^\s"]{1,2000}\z#', $f->text('ocspurl')) === 1, 'ocspurl', 'OCSP URL must be a valid URL address.');
		}
		$f->choice('verbosity_level', self::VERBOSITY, 'The selected Verbosity Level is not valid.');
		$f->choice('create_gw', self::CREATE_GW, 'The selected Gateway creation option is not valid.');
		if (strlen($f->text('description')) > 200 || preg_match('/[\x00-\x1F\x7F]/', $f->text('description')) === 1) {
			$f->fail('description', 'Enter a description of at most 200 printable characters.');
		}
		if (preg_match('/[\x00-\x09\x0B-\x1F\x7F]/', $custom) === 1) {
			$f->fail('custom_options', 'Custom options may not contain control characters.');
		}
		$f->throwIfAny();

		[$role, $address] = array_pad(explode('|', $interface, 2), 2, '');
		$record = ['vpnid' => (string)($vpnid !== 0 ? $vpnid : $section->nextVpnid())];
		if ($f->on('disable')) {
			$record['disable'] = true;
		}
		$record['mode'] = $mode;
		if ($authmode !== [] && $userAuth) {
			$record['authmode'] = implode(',', $authmode);
		}
		$record += ['protocol' => $f->text('protocol'), 'dev_mode' => $f->text('dev_mode'), 'interface' => $role, 'ipaddr' => $address,
			'local_port' => $f->text('local_port'), 'description' => $f->text('description'), 'custom_options' => $custom];
		if ($tls) {
			if ($f->on('tlsauth_enable')) {
				$record['tls'] = base64_encode($tlsKey);
				$record['tls_type'] = $f->text('tls_type');
				$record['tlsauth_keydir'] = $f->text('tlsauth_keydir');
			}
			$record['caref'] = $f->text('caref');
			$record['crlref'] = $f->text('crlref');
			if ($f->on('ocspcheck')) {
				$record['ocspcheck'] = 'yes';
			}
			$record += ['ocspurl' => $f->text('ocspurl'), 'certref' => $f->text('certref'), 'dh_length' => $f->text('dh_length'),
				'ecdh_curve' => $f->text('ecdh_curve'), 'cert_depth' => $f->text('cert_depth')];
			if ($mode === 'server_tls_user') {
				$record['strictusercn'] = $f->yes('strictusercn');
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
		$record += ['remote_network' => $f->text('remote_network'), 'remote_networkv6' => $f->text('remote_networkv6'), 'gwredir' => $f->yes('gwredir'),
			'gwredir6' => $f->yes('gwredir6'), 'local_network' => $f->text('local_network'), 'local_networkv6' => $f->text('local_networkv6')];
		if ($f->text('tunnel_networkv6_type') === 'track6') {
			$record += ['tunnel_networkv6_type' => 'track6', 'tunnel_track6_interface' => $f->text('tunnel_track6_interface'),
				'tunnel_track6_prefix_id' => $f->text('tunnel_track6_prefix_id')];
		}
		$record += ['maxclients' => $f->text('maxclients'), 'connlimit' => $f->text('connlimit'), 'allow_compression' => $f->text('allow_compression'),
			'compression' => $f->text('compression'), 'compression_push' => $f->yes('compression_push'), 'passtos' => $f->yes('passtos'),
			'client2client' => $f->yes('client2client'), 'dynamic_ip' => $f->yes('dynamic_ip'), 'topology' => $f->text('topology'),
			'serverbridge_dhcp' => $f->yes('serverbridge_dhcp'), 'serverbridge_interface' => $f->text('serverbridge_interface'),
			'serverbridge_routegateway' => $f->yes('serverbridge_routegateway'), 'serverbridge_dhcp_start' => $f->text('serverbridge_dhcp_start'),
			'serverbridge_dhcp_end' => $f->text('serverbridge_dhcp_end')];
		$record += $f->pushedRecord();
		if ($f->on('push_blockoutsidedns')) {
			$record['push_blockoutsidedns'] = 'yes';
		}
		$record['username_as_common_name'] = $f->on('username_as_common_name') ? 'enabled' : 'disabled';
		if ($udp && $f->on('udp_fast_io')) {
			$record['udp_fast_io'] = 'yes';
		}
		if ($udp && $f->text('exit_notify') !== '' && $f->text('exit_notify') !== 'none') {
			$record['exit_notify'] = $f->text('exit_notify');
		}
		$record['sndrcvbuf'] = $f->text('sndrcvbuf');
		if ($f->on('push_register_dns')) {
			$record['push_register_dns'] = 'yes';
		}
		if ($f->on('ntp_server_enable')) {
			$record['ntp_server1'] = trim($f->text('ntp_server1'));
			$record['ntp_server2'] = trim($f->text('ntp_server2'));
		}
		$record += $f->netbiosRecord();
		$record['create_gw'] = $f->text('create_gw');
		$record['verbosity_level'] = $f->text('verbosity_level');
		if ($f->on('duplicate_cn')) {
			$record['duplicate_cn'] = true;
		}
		if ($dataCiphers !== []) {
			$record['data_ciphers'] = implode(',', $dataCiphers);
		}
		$record += ['data_ciphers_fallback' => $fallback, 'ping_method' => $f->text('ping_method'), 'keepalive_interval' => $f->text('keepalive_interval'),
			'keepalive_timeout' => $f->text('keepalive_timeout'), 'ping_seconds' => $f->text('ping_seconds'), 'ping_push' => $f->yes('ping_push'),
			'ping_action' => $f->text('ping_action'), 'ping_action_seconds' => $f->text('ping_action_seconds'), 'ping_action_push' => $f->yes('ping_action_push'),
			'inactive_seconds' => $f->text('inactive_seconds')];
		return $record;
	}
}
