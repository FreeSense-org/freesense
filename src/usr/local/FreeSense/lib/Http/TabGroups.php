<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

/**
 * The tab strips of the pinned Development 1.2 pages as data (planning/base-shell/old-tabs.tsv). A tab is a registered page
 * (`pageId`), a shell path with the grant that opens it (`path`, `grant`), or an entry declared not ported yet (`notPorted`),
 * which the shell draws greyed like an unported menu entry. A group marked `generated` expands one tab per interface from the
 * appliance facts (NavigationDefinition::expand). `parent` names the group whose strip is drawn above this one.
 */
final class TabGroups {
	/** @return list<array<string,mixed>> */
	public static function standard(): array {
		$page = static fn(string $label, string $pageId, array $extra = []): array => ['label' => $label, 'pageId' => $pageId] + $extra;
		$path = static fn(string $label, string $path, string $grant, array $extra = []): array => ['label' => $label, 'path' => $path, 'grant' => $grant] + $extra;
		$todo = static fn(string $label): array => ['label' => $label, 'notPorted' => true];
		$group = static fn(string $id, string $label, array $items, array $extra = []): array => ['id' => $id, 'label' => $label, 'items' => $items] + $extra;
		// A System Logs view: one page, the log named in the query (the catalogue of FreeSense\System\Logs\LogCatalog).
		$log = static fn(string $id): string => '/status/logs/system?log=' . $id;
		return [
			$group('system-advanced', 'Advanced', [
				$page('Admin Access', 'system-advanced-admin'), $page('Firewall & NAT', 'system-advanced-firewall'), $page('Networking', 'system-advanced-network'),
				$page('Performance', 'system-advanced-performance'), $page('Miscellaneous', 'system-advanced-misc'),
				$page('System Tunables', 'system-advanced-tunables'), $page('Notifications', 'system-advanced-notifications'),
			]),
			$group('system-update', 'Update', [$page('System Update', 'system-update'), $page('Update Settings', 'system-update-settings')]),
			$group('system-routing', 'Routing', [
				$path('Gateways', '/system/routing/gateways', 'gateways'), $path('Static Routes', '/system/routing/routes', 'staticRoutes'),
				$path('Gateway Groups', '/system/routing/groups', 'gatewayGroups'),
			]),
			$group('system-usermanager', 'User Manager', [
				$path('Users', '/system/user-manager', 'userManager'), $path('Groups', '/system/user-manager/groups', 'groupManager'), $page('Settings', 'system-usermanager-settings'),
				$path('Change password', '/system/user-manager/password', 'ownPassword'), $page('Authentication Servers', 'system-authservers'),
				$page('Two-Factor', 'system-two-factor'),
			]),
			$group('system-certificates', 'Certificates', [
				$page('Authorities', 'system-certificate-authorities'), $page('Certificates', 'system-certificate-list'),
				$page('Revocation', 'system-certificate-revocation'), $page('Renew', 'system-certificate-renew'),
			]),
			$group('system-bootenv', 'Boot Environments', [$page('Environments', 'system-boot-environments', ['icon' => 'fa-layer-group']),
				$page('Settings', 'system-boot-environment-settings', ['icon' => 'fa-gear'])]),
			$group('system-packages', 'Package Manager', [
				$page('Installed Packages', 'system-packages-installed', ['icon' => 'fa-list-check']), $page('Available Packages', 'system-packages-available', ['icon' => 'fa-box-open']),
				$page('Repositories', 'system-packages-repositories', ['icon' => 'fa-database']), $page('Install', 'system-packages-install', ['icon' => 'fa-download']),
			]),
			$group('system-high-availability', 'High Availability Sync', [$page('Settings', 'system-high-availability')]),
			$group('system-restapi', 'REST API', [
				$page('Settings', 'system-restapi-settings'), $page('Listeners', 'system-restapi-listeners'), $path('All Keys', '/system/rest-api/keys', 'allApiKeys'),
				$path('My API Keys', '/system/rest-api/my-keys', 'ownApiKeys'), $page('Guide', 'system-restapi-guide'), $page('API Explorer', 'system-restapi-explorer'),
			]),
			$group('interfaces', 'Interfaces', [
				$page('Interface Assignments', 'interface-assignments', ['related' => ['/interfaces', '/interfaces/ipv6']]),
				$path('NIC Settings', '/interfaces/nic-settings', 'nicSettings', ['related' => ['/interfaces/nic-settings/profile']]),
				$path('Interface Groups', '/interfaces/groups', 'interfaceGroups'),
				$page('VLANs', 'interfaces-vlans'), $page('Bridges', 'interfaces-bridges'), $page('LAGGs', 'interfaces-laggs'), $page('Wireless', 'interfaces-wireless'), $page('QinQs', 'interfaces-qinqs'),
					$page('PPPs', 'interfaces-ppps', ['icon' => 'fa-phone']), $page('GREs', 'interfaces-gres'), $page('GIFs', 'interfaces-gifs'), $page('VXLANs', 'interfaces-vxlans'),
			]),
			$group('firewall-aliases', 'Aliases', [
				$path('IP', '/firewall/aliases', 'aliases'), $path('Ports', '/firewall/aliases/ports', 'aliases'), $path('URLs', '/firewall/aliases/urls', 'aliases'), $page('All', 'firewall-aliases-all'),
			]),
			$group('firewall-nat', 'NAT', [
				$path('Port Forward', '/firewall/nat/port-forwards', 'portForwards'), $path('1:1', '/firewall/nat/one-to-one', 'oneToOne'),
				$path('Outbound', '/firewall/nat/outbound', 'nat'), $path('NPt', '/firewall/nat/npt', 'npt'),
			]),
			$group('firewall-shaper', 'Traffic Shaper', [$page('By Interface', 'firewall-shaper'), $page('By Queue', 'firewall-shaper-queues'),
				$page('Limiters', 'firewall-limiters'), $page('Wizards', 'firewall-shaper-wizards')]),
			$group('firewall-rules-interfaces', 'Rules', [$path('Floating', '/firewall?if=floating', 'firewall')],
				['generated' => 'rules', 'grant' => 'firewall', 'template' => '/firewall?if={id}']),
			$group('diagnostics-backup', 'Backup & Restore', [
				$page('Backup & Restore', 'diagnostics-backup'), $path('Configuration History', '/diagnostics/configuration-history', 'configurationHistory'),
				$page('Remote Backup', 'diagnostics-backup-remote'),
				$path('Import 1.2', '/diagnostics/backup/import', 'configurationImport'),
			]),
			$group('diagnostics-states', 'States', [
				$path('States', '/diagnostics/states', 'states'), $path('Source Tracking', '/diagnostics/states/sources', 'sourceTracking'),
				$path('Reset States', '/diagnostics/states/reset', 'resetStates'),
			]),
			$group('status-logs', 'System Logs', [
				$path('System', $log('system'), 'systemLogs', ['related' => array_map($log, ['gateways', 'routing', 'wireless', 'gui', 'boot'])]),
				$path('Firewall', '/status/logs/firewall', 'firewallLogs', ['related' => ['/status/logs/firewall/live', '/status/logs/firewall/summary']]),
				$path('DHCP', $log('dhcp'), 'systemLogs'),
				$path('Authentication', $log('auth'), 'systemLogs', ['related' => array_map($log, ['portal-auth', 'user-events', 'account-changes'])]),
				$path('IPsec', $log('ipsec'), 'systemLogs'), $path('PPP', $log('ppp'), 'systemLogs'),
				$page('PPPoE/L2TP Server', 'status-logs-vpn'), $page('DNS Resolver', 'status-logs-resolver'), $path('OpenVPN', $log('openvpn'), 'systemLogs'),
				$path('NTP', $log('ntp'), 'systemLogs'), $path('Packages', '/status/logs/packages', 'packageLogs'),
				$path('Settings', '/status/logs/settings', 'logDisplay'),
			]),
			$group('status-logs-sub-filter', 'Firewall Logs', [
				$path('Normal', '/status/logs/firewall', 'firewallLogs'), $path('Dynamic', '/status/logs/firewall/live', 'liveFirewallLogs'),
				$path('Summary', '/status/logs/firewall/summary', 'firewallLogSummary'),
			], ['parent' => 'status-logs']),
			$group('status-logs-sub-system', 'System Logs', [
				$path('General', $log('system'), 'systemLogs'), $path('Gateways', $log('gateways'), 'systemLogs'), $path('Routing', $log('routing'), 'systemLogs'),
				$page('DNS Resolver', 'status-logs-resolver'), $path('Wireless', $log('wireless'), 'systemLogs'), $path('GUI Service', $log('gui'), 'systemLogs'), $path('OS Boot', $log('boot'), 'systemLogs'),
			], ['parent' => 'status-logs']),
			$group('status-logs-sub-auth', 'Authentication Logs', [
				$path('General', $log('auth'), 'systemLogs'), $path('Captive Portal Auth', $log('portal-auth'), 'systemLogs'),
				$path('PPPoE Logins', '/status/logs/vpn?view=pppoe-logins', 'pppLogs'), $path('L2TP Logins', '/status/logs/vpn?view=l2tp-logins', 'pppLogs'),
				$path('OS User Events', $log('user-events'), 'systemLogs'), $path('OS Account Changes', $log('account-changes'), 'systemLogs'),
			], ['parent' => 'status-logs']),
			$group('status-logs-sub-vpn', 'PPPoE/L2TP Logs', [
				$path('PPPoE Logins', '/status/logs/vpn?view=pppoe-logins', 'pppLogs'), $path('PPPoE Service', '/status/logs/vpn?view=pppoe-service', 'pppLogs'),
				$path('L2TP Logins', '/status/logs/vpn?view=l2tp-logins', 'pppLogs'), $path('L2TP Service', '/status/logs/vpn?view=l2tp-service', 'pppLogs'),
			], ['parent' => 'status-logs']),
			$group('status-gateways', 'Gateways', [
				$path('Gateways', '/status/gateways', 'gatewayStatus'), $path('Gateway Groups', '/status/gateways/groups', 'gatewayGroupStatus'),
			]),
			$group('status-graphs', 'Graphs', [$page('Traffic', 'status-traffic-graph'), $page('CPU Load', 'status-cpu-load')]),
			$group('status-ipsec', 'IPsec', [$page('Overview', 'status-ipsec', ['icon' => 'fa-gauge']), $page('Leases', 'status-ipsec-leases', ['icon' => 'fa-address-book']),
				$page('SADs', 'status-ipsec-sad', ['icon' => 'fa-key']), $page('SPDs', 'status-ipsec-spd', ['icon' => 'fa-list-check'])]),
			$group('status-captiveportal', 'Captive Portal', [$page('Active Users', 'status-captive-portal', ['icon' => 'fa-users']),
				$page('Active Vouchers', 'status-captive-portal-vouchers', ['icon' => 'fa-ticket']), $page('Voucher Rolls', 'status-captive-portal-voucher-rolls', ['icon' => 'fa-layer-group']),
				$page('Test Vouchers', 'status-captive-portal-test', ['icon' => 'fa-vial']), $page('Expire Vouchers', 'status-captive-portal-expire', ['icon' => 'fa-hourglass-end'])]),
			$group('status-wireless-interfaces', 'Wireless', [], ['generated' => 'wireless', 'grant' => 'wirelessStatus', 'template' => '/status/wireless?if={id}']),
			$group('services-dnsresolver', 'DNS Resolver', [
				$path('General Settings', '/services/dns', 'resolver'), $page('Host Overrides', 'dns-host-overrides'),
				$path('Domain Overrides', '/services/dns/domain-overrides', 'resolver'), $path('Access Lists', '/services/dns/access-lists', 'dnsAccessLists'),
				$path('Advanced Settings', '/services/dns/advanced', 'dnsAdvanced'),
			]),
			$group('services-dnsforwarder', 'DNS Forwarder', [$page('General Settings', 'services-dns-forwarder', ['icon' => 'fa-gear']),
				$page('Host Overrides', 'dns-forwarder-hosts', ['icon' => 'fa-desktop']), $page('Domain Overrides', 'dns-forwarder-domains', ['icon' => 'fa-globe'])]),
			$group('services-dyndns', 'Dynamic DNS', [$page('Dynamic DNS Clients', 'services-dynamic-dns', ['icon' => 'fa-arrows-rotate']),
				$page('RFC 2136 Clients', 'services-rfc2136', ['icon' => 'fa-key']), $page('Check IP Services', 'services-check-ip', ['icon' => 'fa-magnifying-glass'])]),
			$group('services-ntp', 'NTP', [$page('Settings', 'services-ntp', ['icon' => 'fa-gear']), $page('ACLs', 'services-ntp-acls', ['icon' => 'fa-shield-halved']),
				$page('Serial GPS', 'services-ntp-gps', ['icon' => 'fa-satellite']), $page('PPS', 'services-ntp-pps', ['icon' => 'fa-wave-square'])]),
			$group('services-captiveportal', 'Captive Portal', [
				$page('Configuration', 'services-captive-portal-configuration', ['icon' => 'fa-gear']), $page('MACs', 'services-captive-portal-macs', ['icon' => 'fa-ethernet']),
				$page('Allowed IP Addresses', 'services-captive-portal-allowed-ips', ['icon' => 'fa-location-dot']),
				$page('Allowed Hostnames', 'services-captive-portal-allowed-hostnames', ['icon' => 'fa-globe']), $page('Vouchers', 'services-captive-portal-vouchers', ['icon' => 'fa-ticket']),
				$page('High Availability', 'services-captive-portal-high-availability', ['icon' => 'fa-clone']), $page('File Manager', 'services-captive-portal-files', ['icon' => 'fa-file-arrow-up']),
			]),
			$group('services-dhcp-interfaces', 'DHCP Server', [$path('Settings', '/services/dhcp/settings', 'dhcpSettings')],
				['generated' => 'static', 'grant' => 'dhcp', 'template' => '/services/dhcp/{id}', 'subPages' => ['/mappings'], 'condition' => 'dhcp-enabled']),
			$group('services-radvd-interfaces', 'Router Advertisement', [],
				['generated' => 'ipv6-ra', 'grant' => 'routerAdvertisement', 'template' => '/services/router-advertisement/{id}', 'portedFor' => ['lan']]),
			$group('vpn-ipsec', 'IPsec', [$page('Tunnels', 'vpn-ipsec-tunnels', ['icon' => 'fa-lock']), $page('Mobile Clients', 'vpn-ipsec-mobile', ['icon' => 'fa-mobile-screen']),
				$page('Pre-Shared Keys', 'vpn-ipsec-keys', ['icon' => 'fa-key']), $page('Advanced Settings', 'vpn-ipsec-settings', ['icon' => 'fa-sliders'])]),
			$group('vpn-openvpn', 'OpenVPN', [$page('Servers', 'vpn-openvpn-servers', ['icon' => 'fa-server']), $page('Clients', 'vpn-openvpn-clients', ['icon' => 'fa-laptop']),
				$page('Client Specific Overrides', 'vpn-openvpn-csc', ['icon' => 'fa-user-gear']), $page('Wizards', 'vpn-openvpn-wizard', ['icon' => 'fa-wand-magic-sparkles'])]),
			$group('vpn-l2tp', 'L2TP', [$page('Configuration', 'vpn-l2tp', ['icon' => 'fa-gear']), $page('Users', 'vpn-l2tp-users', ['icon' => 'fa-users'])]),
		];
	}
}
