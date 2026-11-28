<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

/**
 * Render the client-config-dir files of one client specific override for each TLS server it applies to, as the pinned
 * openvpn_resync_csc() did. Pure: the server records and the alias members come from the caller.
 */
final readonly class OverrideWriter {
	public const array REMOVE_OPTIONS = [
		'remove_route' => 'route', 'remove_iroute' => 'iroute', 'remove_redirect_gateway' => 'redirect-gateway',
		'remove_inactive' => 'inactive', 'remove_ping' => 'ping', 'remove_ping_action' => ['ping-restart', 'ping-exit'],
		'remove_blockoutsidedns' => 'block-outside-dns', 'remove_dnsdomain' => '"dhcp-option DOMAIN"',
		'remove_dnsservers' => '"dhcp-option DNS"', 'remove_ntpservers' => '"dhcp-option NTP"',
		'remove_netbios_ntype' => '"dhcp-option NBT"', 'remove_netbios_scope' => '"dhcp-option NBS"', 'remove_wins' => '"dhcp-option WINS"',
	];

	public function __construct(private ConfigWriter $writer = new ConfigWriter()) {}

	/** The common name as a safe file name in the csc directory (the pinned basename()), or null when it cannot be one. */
	public static function fileName(string $commonName): ?string {
		$name = basename(str_replace('\\', '/', $commonName));
		return $name === '' || $name === '.' || $name === '..' || preg_match('/[\x00-\x1F\x7F]/', $name) === 1 ? null : $name;
	}

	/**
	 * @param list<OpenVpnEntry> $servers every stored server
	 * @param array<string,list<string>> $aliases
	 * @return array<int,string> vpnid => file content, for each enabled TLS server the override applies to
	 */
	public function render(OpenVpnEntry $csc, array $servers, array $aliases = []): array {
		if ($csc->disabled() || self::fileName($csc->value('common_name')) === null) {
			return [];
		}
		$context = new InstanceContext('csc', aliases: $aliases);
		$gateway4 = $gateway6 = $topologyAuto = false;
		$list = $csc->value('server_list') === '' ? [] : explode(',', $csc->value('server_list'));
		$conf = $csc->on('block') ? "disable\n" : '';
		if ($csc->has('push_reset')) {
			if ($csc->has('keep_minimal')) {
				$gateway4 = $gateway6 = $topologyAuto = true;
			}
			$conf .= "push-reset\n";
		} elseif ($csc->value('remove_options') !== '') {
			foreach (explode(',', $csc->value('remove_options')) as $option) {
				if (!isset(self::REMOVE_OPTIONS[$option])) {
					continue;
				}
				if ($csc->has('keep_minimal') && $option === 'remove_route') {
					$gateway4 = $gateway6 = true;
				}
				foreach ((array)self::REMOVE_OPTIONS[$option] as $name) {
					$conf .= "push-remove {$name}\n";
				}
			}
		}
		if ($csc->value('local_network') !== '') {
			$conf .= $this->writer->routes($csc->value('local_network'), 4, $context, true);
		}
		if ($csc->value('local_networkv6') !== '') {
			$conf .= $this->writer->routes($csc->value('local_networkv6'), 6, $context, true);
		}
		$conf .= $this->writer->routes($csc->value('remote_network'), 4, $context, false, true);
		$conf .= $this->writer->routes($csc->value('remote_networkv6'), 6, $context, false, true);
		if ($csc->value('gateway') !== '') {
			$gateway4 = false;
			$conf .= 'push "route-gateway ' . $csc->value('gateway') . "\"\n";
		}
		if ($csc->value('gateway6') !== '') {
			$gateway6 = false;
			$conf .= 'push "route-ipv6-gateway ' . $csc->value('gateway6') . "\"\n";
		}
		if ($csc->has('inactive_seconds')) {
			$conf .= 'push "inactive ' . $csc->value('inactive_seconds') . "\"\n";
		}
		if ($csc->has('ping_seconds')) {
			$conf .= 'push "ping ' . $csc->value('ping_seconds') . "\"\n";
		}
		if ($csc->has('ping_action')) {
			$conf .= 'push "' . str_replace('_', '-', $csc->value('ping_action')) . ' ' . $csc->value('ping_action_seconds') . "\"\n";
		}
		$conf .= ConfigWriter::pushedOptions($csc);
		$conf .= ConfigWriter::custom($csc->value('custom_options'));
		$files = [];
		foreach ($servers as $server) {
			if ($server->disabled() || !$server->isTlsServer() || $server->vpnid() === 0
				|| ($list !== [] && !in_array((string)$server->vpnid(), $list, true))) {
				continue;
			}
			$text = $conf;
			$topology = $server->devMode() === 'tap' ? 'subnet' : $server->value('topology');
			if ($topologyAuto) {
				$text .= "push \"topology {$topology}\"\n";
			}
			if ($gateway6) {
				$network = $csc->value('tunnel_networkv6') !== '' ? $csc->value('tunnel_networkv6') : $server->value('tunnel_networkv6');
				[$ip, $prefix] = $this->writer->tunnel($network, $context);
				if ($ip !== '') {
					$text .= 'push "route-ipv6-gateway ' . TunnelMath::after(TunnelMath::network($ip, $prefix)) . "\"\n";
				}
			}
			if ($gateway4) {
				$network = $topology === 'subnet' ? $server->value('tunnel_network') : $csc->value('tunnel_network');
				[$ip, $prefix] = $this->writer->tunnel($network, $context);
				if ($ip !== '') {
					$text .= 'push "route-gateway ' . TunnelMath::after(TunnelMath::network($ip, $prefix)) . "\"\n";
				}
			}
			if ($server->value('tunnel_network') !== '' && $csc->value('tunnel_network') !== '') {
				[$ip, $prefix] = $this->writer->tunnel($csc->value('tunnel_network'), $context);
				if ($ip !== '') {
					if ($server->devMode() === 'tap' || $server->value('topology') === 'subnet') {
						$text .= "ifconfig-push {$ip} " . TunnelMath::netmask($prefix) . "\n";
					} else {
						$base = TunnelMath::network($ip, $prefix);
						$text .= 'ifconfig-push ' . TunnelMath::after($base, 2) . ' ' . TunnelMath::after($base, 1) . "\n";
					}
				}
			}
			if ($server->value('tunnel_networkv6') !== '' && $csc->value('tunnel_networkv6') !== '') {
				[$ip, $prefix] = $this->writer->tunnel($server->value('tunnel_networkv6'), $context);
				if ($ip !== '') {
					$text .= 'ifconfig-ipv6-push ' . $csc->value('tunnel_networkv6') . ' ' . TunnelMath::ipv6Pair($ip, $prefix)[0] . "\n";
				}
			}
			$files[$server->vpnid()] = $text;
		}
		return $files;
	}
}
