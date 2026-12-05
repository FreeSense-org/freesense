<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Logs;

/**
 * The logs of Status > System Logs (pinned status_logs.php `$allowed_logs`, REST `restapi_log_catalog()`), in tab order. The
 * catalogue is the allow-list: a request names an id, the file is fixed here.
 *
 * Ids are URL words. `settings` keeps the pinned element names so a 1.2 configuration's per-log overrides keep working
 * (`system_settings`, `dmesg.boot_settings`). The wireless log is written by the access point daemon (hostapd and wpa_supplicant) of the Wireless interfaces.
 */
final readonly class LogCatalog {
	public const string DEFAULT = 'system';
	public const string FIREWALL = 'firewall';

	/** @var list<LogDefinition> */
	private array $logs;
	/** The private firewall decision log: read by its own page, cleared and reset here (the pinned Firewall tab). */
	public LogDefinition $firewall;

	public function __construct(string $directory = '/var/log', string $boot = '/var/run/dmesg.boot') {
		$file = static fn(string $name): string => $directory . '/' . $name;
		$this->firewall = new LogDefinition(self::FIREWALL, 'Firewall', $file('filter.log'), 'filter_settings', 'system');
		$this->logs = [
			new LogDefinition('system', 'General', $file('messages'), 'system_settings', 'system', hidePpp: true),
			new LogDefinition('gateways', 'Gateways', $file('gateways.log'), 'gateways_settings', 'system', rotates: true),
			new LogDefinition('routing', 'Routing', $file('routing.log'), 'routing_settings', 'system', rotates: true),
			new LogDefinition('resolver', 'DNS Resolver', $file('resolver.log'), 'resolver_settings', 'system', hidePpp: true),
			new LogDefinition('wireless', 'Wireless', $file('wireless.log'), 'wireless_settings', 'system', rotates: true),
			new LogDefinition('gui', 'GUI Service', $file('gui.log'), 'nginx_settings', 'system', rotates: true),
			new LogDefinition('boot', 'OS Boot', $boot, 'dmesg.boot_settings', 'system', rawOnly: true, clearable: false),
			new LogDefinition('dhcp', 'DHCP', $file('dhcpd.log'), 'dhcpd_settings', 'service', rotates: true),
			new LogDefinition('auth', 'Authentication', $file('auth.log'), 'auth_settings', 'auth'),
			new LogDefinition('portal-auth', 'Captive Portal Auth', $file('portalauth.log'), 'portalauth_settings', 'auth'),
			new LogDefinition('user-events', 'OS User Events', $file('utx.log'), 'utx_settings', 'auth', LogDefinition::LOGINS, clearable: false),
			new LogDefinition('account-changes', 'OS Account Changes', $file('userlog'), 'userlog_settings', 'auth', rawOnly: true),
			new LogDefinition('ipsec', 'IPsec', $file('ipsec.log'), 'ipsec_settings', 'service', rotates: true),
			new LogDefinition('ppp', 'PPP', $file('ppp.log'), 'ppp_settings', 'service'),
			new LogDefinition('openvpn', 'OpenVPN', $file('openvpn.log'), 'openvpn_settings', 'service', rotates: true),
			new LogDefinition('ntp', 'NTP', $file('ntpd.log'), 'ntpd_settings', 'service', rotates: true),
		];
	}

	/** @return list<LogDefinition> */
	public function all(): array {
		return $this->logs;
	}

	public function find(string $id): ?LogDefinition {
		foreach ($this->logs as $log) {
			if ($log->id === $id) return $log;
		}
		return null;
	}

	/** @return list<string> the ids Clear log accepts: every clearable log and the firewall log */
	public function clearableIds(): array {
		return [...array_map(static fn(LogDefinition $log): string => $log->id, array_filter($this->logs, static fn(LogDefinition $log): bool => $log->clearable)),
			self::FIREWALL];
	}

	/** @return list<string> */
	public function ids(): array {
		return array_map(static fn(LogDefinition $log): string => $log->id, $this->logs);
	}
}
