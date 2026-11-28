<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

/**
 * Render the `config.ovpn` of one server or client from its stored record, in the directive order of the pinned
 * openvpn_reconfigure(). Pure: everything outside the record comes from the InstanceContext.
 *
 * Intentional differences (planning/openvpn.md): daemon(8) supervises the process, so `daemon`, `writepid` and the
 * commented `user`/`group` lines are gone; the link, TLS-verify and user authentication hooks call the FreeSense CLI;
 * the CA chain and the revocation list are files (`ca`, `crl-verify`) instead of a hashed `capath`.
 */
final readonly class ConfigWriter {
	public const array TLS_SERVER_MODES = ['p2p_tls', 'server_tls', 'server_user', 'server_tls_user'];
	public const string DEFAULT_CIPHERS = 'AES-256-GCM,AES-128-GCM,CHACHA20-POLY1305';

	public function render(OpenVpnEntry $entry, InstanceContext $context): string {
		$mode = $entry->kind;
		$s = $entry;
		$devMode = $s->devMode();
		$device = $entry->device();
		$proto = strtolower($s->value('protocol'));
		if (str_starts_with($s->value('protocol'), 'TCP')) {
			$proto .= '-' . $mode;
		}
		$fallback = $s->value('data_ciphers_fallback');
		$digest = $s->value('digest') !== '' ? $s->value('digest') : 'SHA1';
		$conf = "dev {$device}\n";
		if ($s->has('verbosity_level')) {
			$conf .= 'verb ' . $s->value('verbosity_level') . "\n";
		}
		$conf .= "dev-type {$devMode}\n";
		$conf .= "dev-node /dev/{$devMode}{$entry->vpnid()}\n";
		$conf .= "script-security 3\n";
		if ($s->value('ping_method') === 'ping') {
			$conf .= 'ping ' . $s->value('ping_seconds') . "\n";
			if ($s->on('ping_push')) {
				$conf .= 'push "ping ' . $s->value('ping_seconds') . "\"\n";
			}
			$action = str_replace('_', '-', $s->value('ping_action'));
			$conf .= "{$action} " . $s->value('ping_action_seconds') . "\n";
			if ($s->on('ping_action_push')) {
				$conf .= "push \"{$action} " . $s->value('ping_action_seconds') . "\"\n";
			}
		} else {
			$conf .= 'keepalive ' . ($s->on('keepalive_interval') ? $s->value('keepalive_interval') : '10') . ' '
				. ($s->on('keepalive_timeout') ? $s->value('keepalive_timeout') : '60') . "\n";
		}
		$conf .= "ping-timer-rem\npersist-tun\npersist-key\n";
		$conf .= "proto {$proto}\n";
		$conf .= "auth {$digest}\n";
		$conf .= 'up "' . InstanceContext::LINK . ' ' . ($s->on('dns_add') ? 'up-dns' : 'up') . "\"\n";
		$conf .= 'down "' . InstanceContext::LINK . " down\"\n";
		if ($mode === 'server' && in_array($s->value('mode'), ['server_user', 'server_tls_user', 'server_tls'], true)) {
			// Duplicate connection limit, RADIUS attributes and per-user rules (pinned openvpn.attributes.sh).
			$conf .= 'client-connect "' . InstanceContext::CLI . ' client-connect ' . $context->instance . "\"\n";
			$conf .= 'client-disconnect "' . InstanceContext::CLI . ' client-disconnect ' . $context->instance . "\"\n";
		}
		if ($devMode === 'tun' && $context->learnDomain !== null
			&& (in_array($s->value('mode'), ['server_tls', 'server_tls_user'], true)
				|| ($s->value('mode') === 'server_user' && $s->value('username_as_common_name') === 'enabled'))) {
			$conf .= 'learn-address "' . InstanceContext::CLI . ' learn-address ' . $context->learnDomain . "\"\n";
		}
		switch ($s->value('protocol')) {
			case 'UDP':
			case 'TCP':
				$conf .= "multihome\n";
				break;
			case 'UDP4':
			case 'TCP4':
				if ($context->localIpv4 !== null) {
					$conf .= "local {$context->localIpv4}\n";
				}
				if ($s->value('interface') === 'any') {
					$conf .= "multihome\n";
				}
				break;
			case 'UDP6':
			case 'TCP6':
				if ($context->localIpv6 !== null) {
					$conf .= "local {$context->localIpv6}\n";
				}
				if ($s->value('interface') === 'any') {
					$conf .= "multihome\n";
				}
				break;
		}
		if ($context->mtu !== null) {
			$conf .= "tun-mtu {$context->mtu}\n";
			if ($mode === 'client') {
				$conf .= "pull-filter ignore \"tun-mtu\"\n";
			}
		}
		[$ip, $cidr] = $this->tunnel($s->value('tunnel_network'), $context);
		$mask = $ip !== '' ? TunnelMath::netmask($cidr) : '';
		if ($mode === 'server') {
			$conf .= $this->server($s, $context, $ip, $cidr, $mask);
		} else {
			$conf .= $this->client($s, $context, $devMode);
		}
		if (str_starts_with($s->value('mode'), 'p2p')) {
			$conf .= $this->routes($s->value('remote_network'), 4, $context, false);
			$conf .= $this->routes($s->value('remote_networkv6'), 6, $context, false);
		}
		$conf .= $this->keys($s, $context, $mode);
		if ($s->value('mode') === 'p2p_shared_key') {
			$conf .= "cipher {$fallback}\n";
		} else {
			$conf .= 'data-ciphers ' . str_replace(',', ':', self::cipherList($s->has('data_ciphers') ? $s->value('data_ciphers') : self::DEFAULT_CIPHERS, $fallback)) . "\n";
			$conf .= "data-ciphers-fallback {$fallback}\n";
		}
		if ($s->value('allow_compression') !== '') {
			$conf .= 'allow-compression ' . $s->value('allow_compression') . "\n";
		}
		$compression = match ($s->value('compression')) {
			'none' => 'compress ',
			'lz4', 'lz4-v2', 'lzo', 'stub', 'stub-v2' => 'compress ' . $s->value('compression'),
			'noadapt' => 'comp-noadapt',
			'adaptive', 'yes', 'no' => 'comp-lzo ' . $s->value('compression'),
			default => '',
		};
		if ($s->value('allow_compression') !== 'no' && $compression !== '') {
			$conf .= "{$compression}\n";
			if ($s->on('compression_push')) {
				$conf .= "push \"{$compression}\"\n";
			}
		}
		if ($s->on('passtos')) {
			$conf .= "passtos\n";
		}
		if ($mode === 'client') {
			$conf .= "resolv-retry infinite\n";
		}
		if ($s->on('dynamic_ip')) {
			$conf .= "persist-remote-ip\nfloat\n";
		}
		if (in_array($s->value('mode'), self::TLS_SERVER_MODES, true) && $ip !== '' && $cidr < 30 && $devMode !== 'tap') {
			$conf .= 'topology ' . ($s->value('topology') !== '' ? $s->value('topology') : 'subnet') . "\n";
		}
		if ($mode === 'client' && $s->on('route_no_exec')) {
			$conf .= "route-noexec\n";
		}
		$udp = strtolower(substr($s->value('protocol'), 0, 3)) === 'udp';
		if ($s->on('udp_fast_io') && $udp && !$s->on('use_shaper')) {
			$conf .= "fast-io\n";
		}
		$notify = $s->value('exit_notify');
		if ($notify !== '' && preg_match('/\A[0-9]+\z/', $notify) === 1 && $notify !== '0' && $udp
			&& (($mode === 'server' && $s->value('mode') !== 'p2p_shared_key' && $cidr < 30 && $ip !== '')
				|| ($mode === 'client' && $s->value('mode') !== 'p2p_shared_key' && ($cidr < 30 || $ip === '')))) {
			$conf .= "explicit-exit-notify {$notify}\n";
		}
		if ($s->on('inactive_seconds') && !($mode === 'server' && ($s->value('mode') === 'p2p_shared_key' || $cidr >= 30 || $ip === ''))) {
			$conf .= 'inactive ' . $s->value('inactive_seconds') . "\n";
		}
		if (preg_match('/\A[1-9][0-9]*\z/', $s->value('sndrcvbuf')) === 1) {
			$conf .= 'sndbuf ' . $s->value('sndrcvbuf') . "\nrcvbuf " . $s->value('sndrcvbuf') . "\n";
		}
		$conf .= self::custom($s->value('custom_options'));
		if ($mode === 'client' && $s->on('route_no_pull')) {
			$conf .= "route-nopull\n";
		}
		return $conf;
	}

	private function server(OpenVpnEntry $s, InstanceContext $context, string $ip, int $cidr, string $mask): string {
		$conf = '';
		if ($s->value('tunnel_networkv6_type') === 'track6') {
			[$ipv6, $prefix] = $context->track6Prefix !== null ? [$context->track6Prefix, 64] : ['', 0];
		} else {
			[$ipv6, $prefix] = $this->tunnel($s->value('tunnel_networkv6'), $context);
		}
		$csc = 'client-config-dir ' . $context->path('csc') . "\n";
		$mode = $s->value('mode');
		if (in_array($mode, self::TLS_SERVER_MODES, true)) {
			$conf .= "tls-server\n";
		}
		switch ($mode) {
			case 'p2p_tls':
				if (($ip !== '' && $mask !== '') || ($ipv6 !== '' && $prefix !== 0)) {
					$addCsc = false;
					if ($ip !== '' && $cidr < 30) {
						$addCsc = true;
						$conf .= "server {$ip} {$mask}\n";
					}
					if ($ipv6 !== '') {
						$addCsc = true;
						$conf .= "server-ipv6 {$ipv6}/{$prefix}\n";
					}
					if ($addCsc) {
						$conf .= $csc;
					}
				}
				// The pinned writer continues with the peer-to-peer addresses.
			case 'p2p_shared_key':
				if ($ip !== '' && $mask !== '') {
					[$ip1, $ip2] = TunnelMath::ipv4Pair($ip, $cidr);
					$conf .= $s->devMode() === 'tun' ? "ifconfig {$ip1} {$ip2}\n" : "ifconfig {$ip1} {$mask}\n";
				}
				if ($ipv6 !== '' && $prefix !== 0) {
					[$v1, $v2] = TunnelMath::ipv6Pair($ipv6, $prefix);
					$conf .= $s->devMode() === 'tun' ? "ifconfig-ipv6 {$v1} {$v2}\n" : "ifconfig-ipv6 {$v1}/{$prefix} {$v2}\n";
				}
				break;
			case 'server_tls':
			case 'server_user':
			case 'server_tls_user':
				if (($ip !== '' && $mask !== '') || ($ipv6 !== '' && $prefix !== 0)) {
					if ($ip !== '') {
						$conf .= "server {$ip} {$mask}\n";
					}
					if ($ipv6 !== '') {
						$conf .= "server-ipv6 {$ipv6}/{$prefix}\n";
					}
					$conf .= $csc;
				} elseif ($s->on('serverbridge_dhcp')) {
					$bridge = $s->value('serverbridge_interface');
					if ($bridge !== '' && $bridge !== 'none') {
						$start = $s->value('serverbridge_dhcp_start');
						$end = $s->value('serverbridge_dhcp_end');
						if ($context->bridgeIpv4 !== null && $context->bridgeMask !== null && filter_var($start, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)
							&& filter_var($end, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
							$conf .= "server-bridge {$context->bridgeIpv4} {$context->bridgeMask} {$start} {$end}\n" . $csc;
						} else {
							$conf .= "mode server\n";
						}
						if ($s->on('serverbridge_routegateway') && $context->bridgeIpv4 !== null) {
							$conf .= "push \"route-gateway {$context->bridgeIpv4}\"\n";
						}
					} else {
						$conf .= "mode server\n";
					}
				}
				break;
		}
		if ($mode === 'server_user' || $mode === 'server_tls_user') {
			if ($mode === 'server_user') {
				$conf .= "verify-client-cert none\n";
			}
			if (!str_contains($conf, 'server-bridge') && $s->value('username_as_common_name') !== 'disabled') {
				$conf .= "username-as-common-name\n";
			}
			if ($s->value('authmode') !== '') {
				$conf .= 'plugin ' . InstanceContext::AUTH_PLUGIN . ' ' . InstanceContext::CLI . ' auth ' . $context->instance . "\n";
			}
		}
		$depth = $s->has('cert_depth') ? $s->value('cert_depth') : (str_contains($mode, 'tls') ? '1' : '');
		if (preg_match('/\A[0-9]+\z/', $depth) === 1 && $context->hasCertificate) {
			$conf .= 'tls-verify "' . InstanceContext::CLI . ' tls-verify ' . $context->instance . ' ' . $depth . "\"\n";
		}
		$conf .= 'lport ' . $s->value('local_port') . "\n";
		$conf .= 'management ' . $context->path('sock') . " unix\n";
		if ($s->on('maxclients')) {
			$conf .= 'max-clients ' . $s->value('maxclients') . "\n";
		}
		if ($s->value('local_network') !== '' && !$s->on('gwredir')) {
			$conf .= $this->routes($s->value('local_network'), 4, $context, true);
		}
		if ($s->value('local_networkv6') !== '' && !$s->on('gwredir6')) {
			$conf .= $this->routes($s->value('local_networkv6'), 6, $context, true);
		}
		if (in_array($mode, self::TLS_SERVER_MODES, true)) {
			$conf .= self::pushedOptions($s);
			if ($s->on('client2client')) {
				$conf .= "client-to-client\n";
			}
		}
		if ($mode !== 'p2p_shared_key' && $s->has('duplicate_cn')) {
			$conf .= "duplicate-cn\n";
		}
		if ($mode !== 'p2p_shared_key' && $s->has('remote_cert_tls')) {
			$conf .= "remote-cert-tls client\n";
		}
		return $conf;
	}

	private function client(OpenVpnEntry $s, InstanceContext $context, string $devMode): string {
		$conf = '';
		$pull = false;
		if ($s->value('mode') === 'p2p_tls') {
			$conf .= "tls-client\n";
		}
		if ($context->localIpv4 === null && $context->localIpv6 === null && !$s->on('local_port')) {
			$conf .= "nobind\n";
		} elseif ($s->on('local_port')) {
			$conf .= 'lport ' . $s->value('local_port') . "\n";
		} else {
			$conf .= "lport 0\n";
		}
		$conf .= 'management ' . $context->path('sock') . " unix\n";
		$remote = strtolower($s->value('protocol'));
		if (str_starts_with($remote, 'tcp')) {
			$remote .= '-client';
		}
		$conf .= 'remote ' . $s->value('server_addr') . ' ' . $s->value('server_port') . " {$remote}\n";
		if ($s->on('use_shaper')) {
			$conf .= 'shaper ' . $s->value('use_shaper') . "\n";
		}
		if ($s->value('tunnel_network') !== '') {
			[$ip, $cidr] = $this->tunnel($s->value('tunnel_network'), $context);
			if ($ip !== '') {
				$mask = TunnelMath::netmask($cidr);
				[$ip1, $ip2] = TunnelMath::ipv4Pair($ip, $cidr);
				if ($devMode === 'tun' && ($s->value('topology') === 'net30' || $cidr >= 30)) {
					$conf .= "ifconfig {$ip2} {$ip1}\n";
				} else {
					$conf .= "ifconfig {$ip2} {$mask}\n";
					$pull = $pull || $s->value('mode') === 'p2p_tls';
				}
			}
		}
		if ($s->value('tunnel_networkv6') !== '') {
			[$ipv6, $prefix] = $this->tunnel($s->value('tunnel_networkv6'), $context);
			if ($ipv6 !== '') {
				[$v1, $v2] = TunnelMath::ipv6Pair($ipv6, $prefix);
				if ($devMode === 'tun') {
					$conf .= "ifconfig-ipv6 {$v2} {$v1}\n";
				} else {
					$conf .= "ifconfig-ipv6 {$v1}/{$prefix} {$v2}\n";
					$pull = $pull || $s->value('mode') === 'p2p_tls';
				}
			}
		}
		if ($s->value('tunnel_network') === '' && $s->value('tunnel_networkv6') === '') {
			$pull = true;
		}
		if ($s->value('mode') === 'p2p_tls' && $pull) {
			$conf .= "pull\n";
		}
		if (($s->on('auth_user') || $s->on('auth_pass')) && $s->value('mode') === 'p2p_tls') {
			$conf .= 'auth-user-pass ' . $context->path('up') . "\n";
			if (!$s->on('auth-retry-none')) {
				$conf .= "auth-retry nointeract\n";
			}
		}
		if ($s->on('proxy_addr')) {
			$conf .= 'http-proxy ' . $s->value('proxy_addr') . ' ' . $s->value('proxy_port');
			if ($s->value('proxy_authtype') !== 'none') {
				$conf .= ' ' . $context->path('proxy_auth') . ' ' . $s->value('proxy_authtype');
			}
			$conf .= "\n";
		}
		if ($s->has('remote_cert_tls')) {
			$conf .= "remote-cert-tls server\n";
		}
		return $conf;
	}

	private function keys(OpenVpnEntry $s, InstanceContext $context, string $mode): string {
		$file = static fn(string $directive, string $option = ''): string => rtrim("{$directive} " . $context->path($directive) . " {$option}") . "\n";
		$conf = '';
		switch ($s->value('mode')) {
			case 'p2p_shared_key':
				// OpenVPN 2.7 refuses a static key without TLS unless explicitly allowed (2.8 removes it); 1.2 tunnels keep working.
				$conf .= $file('secret') . "allow-deprecated-insecure-static-crypto\n";
				break;
			case 'p2p_tls':
			case 'server_tls':
			case 'server_tls_user':
			case 'server_user':
				$conf .= 'ca ' . $context->path('ca.pem') . "\n";
				if ($context->hasCrl) {
					$conf .= 'crl-verify ' . $context->path('crl.pem') . "\n";
				}
				if ($context->hasCertificate) {
					$conf .= $file('cert') . $file('key');
				}
				if ($mode === 'server') {
					$dh = $s->value('dh_length');
					if ($dh === 'none') {
						$conf .= "dh none\n";
					} elseif ($context->dhFile !== null) {
						$conf .= "dh {$context->dhFile}\n";
					}
					$curve = $s->value('ecdh_curve');
					if ($curve !== '' && $curve !== 'none' && preg_match('/\A[A-Za-z0-9_-]{1,64}\z/', $curve) === 1) {
						$conf .= "ecdh-curve {$curve}\n";
					}
				}
				if ($s->value('tls') !== '') {
					if ($s->value('tls_type') === 'crypt') {
						$conf .= $file('tls-crypt');
					} else {
						$direction = $s->value('tlsauth_keydir');
						$option = $mode === 'server'
							? match ($direction) { '1' => '1', '2' => '', default => '0' }
							: match ($direction) { '0' => '0', '2' => '', default => '1' };
						$conf .= $file('tls-auth', $option);
					}
				}
				break;
		}
		return $conf;
	}

	/** The pushed DNS, NTP, NetBIOS and gateway redirect options (openvpn_add_dhcpopts), shared with the override writer. */
	public static function pushedOptions(OpenVpnEntry $s): string {
		$safe = static fn(string $name): string => preg_match('/["\\\\\x00-\x1F\x7F]/', $s->value($name)) === 1 ? '' : $s->value($name);
		$conf = '';
		if ($safe('dns_domain') !== '') {
			$conf .= 'push "dhcp-option DOMAIN ' . $safe('dns_domain') . "\"\n";
		}
		foreach (['dns_server1', 'dns_server2', 'dns_server3', 'dns_server4'] as $name) {
			if ($s->on($name)) {
				$type = filter_var($s->value($name), FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false ? 'DNS6' : 'DNS';
				$conf .= "push \"dhcp-option {$type} " . $s->value($name) . "\"\n";
			}
		}
		if ($s->on('push_blockoutsidedns')) {
			$conf .= "push \"block-outside-dns\"\n";
		}
		if ($s->on('push_register_dns')) {
			$conf .= "push \"register-dns\"\n";
		}
		foreach (['ntp_server1', 'ntp_server2'] as $name) {
			if ($s->on($name)) {
				$conf .= 'push "dhcp-option NTP ' . $s->value($name) . "\"\n";
			}
		}
		if ($s->on('netbios_enable')) {
			if ($s->on('netbios_ntype')) {
				$conf .= 'push "dhcp-option NBT ' . $s->value('netbios_ntype') . "\"\n";
			}
			if ($safe('netbios_scope') !== '') {
				$conf .= 'push "dhcp-option NBS ' . $safe('netbios_scope') . "\"\n";
			}
			foreach (['wins_server1' => 'WINS', 'wins_server2' => 'WINS', 'nbdd_server1' => 'NBDD', 'nbdd_server2' => 'NBDD'] as $name => $option) {
				if ($s->on($name)) {
					$conf .= "push \"dhcp-option {$option} " . $s->value($name) . "\"\n";
				}
			}
		}
		if ($s->on('gwredir')) {
			$conf .= "push \"redirect-gateway def1\"\n";
		}
		if ($s->on('gwredir6')) {
			$conf .= "push \"redirect-gateway ipv6\"\n";
		}
		return $conf;
	}

	/** Custom options separated by semicolons, one directive per line (openvpn_add_custom). */
	public static function custom(string $options): string {
		if ($options === '' || $options === '0') {
			return '';
		}
		return implode('', array_map(static fn(string $option): string => $option . "\n", explode(';', $options)));
	}

	/** The data cipher list with the fallback cipher appended when missing (openvpn_build_data_cipher_list). */
	public static function cipherList(string $ciphers, string $fallback): string {
		if ($ciphers === '') {
			$ciphers = $fallback;
		}
		if (!in_array($fallback, explode(',', $ciphers), true)) {
			$ciphers .= ',' . $fallback;
		}
		return $ciphers;
	}

	/**
	 * `route`, `route-ipv6`, `iroute` or `iroute-ipv6` lines, pushed when asked (openvpn_gen_routes). Alias names expand
	 * to their members of the right family; empty items are skipped.
	 */
	public function routes(string $value, int $family, InstanceContext $context, bool $push, bool $iroute = false): string {
		$routes = '';
		foreach (array_filter(array_map('trim', explode(',', $value)), static fn(string $item): bool => $item !== '') as $network) {
			$members = $context->aliases[$network] ?? [$network];
			foreach ($members as $member) {
				if (isset($context->aliases[$network]) && !TunnelMath::isSubnet($member, $family)) {
					continue;
				}
				$route = $family === 4 ? self::ipv4Route($member, $iroute) : self::ipv6Route($member, $iroute);
				$routes .= $push ? "push \"{$route}\"\n" : "{$route}\n";
			}
		}
		return $routes;
	}

	public static function ipv4Route(string $network, bool $iroute = false): string {
		[$ip, $prefix] = array_pad(explode('/', trim($network), 2), 2, '32');
		return ($iroute ? 'i' : '') . "route {$ip} " . TunnelMath::netmask((int)$prefix);
	}

	public static function ipv6Route(string $network, bool $iroute = false): string {
		[$ip, $prefix] = array_pad(explode('/', trim($network), 2), 2, '');
		return ($iroute ? 'i' : '') . "route-ipv6 {$ip}/" . ($prefix === '' ? '128' : $prefix);
	}

	/**
	 * The address and prefix of a tunnel network, an alias resolving to its first network (openvpn_gen_tunnel_network).
	 * @return array{0:string,1:int} empty address when unset or unusable
	 */
	public function tunnel(string $network, InstanceContext $context): array {
		$network = trim($network);
		if ($network === '') {
			return ['', 0];
		}
		if (isset($context->aliases[$network])) {
			$network = TunnelMath::fix($context->aliases[$network][0] ?? '');
		}
		if (!TunnelMath::isSubnet($network)) {
			return ['', 0];
		}
		return TunnelMath::split($network);
	}
}
