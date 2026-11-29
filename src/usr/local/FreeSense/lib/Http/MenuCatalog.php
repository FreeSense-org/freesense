<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use InvalidArgumentException;

/**
 * The management menu as data: sections > groups > items, in the order and with the labels of the pinned Development 1.2
 * menu (head.inc, fs_menu.inc). Items inside a group follow the old `msort` order (natural, case-insensitive).
 *
 * An item is served by a ported page when it lists `targets` (shell path, permission flag, optional editor flag) or a `pageId`
 * of the PageCatalog; every other item is an unported entry the shell shows greyed and does not follow.
 * The navigation payload is `navigation()`; its shape is the contract of the shell (shell/navigation.js).
 */
final readonly class MenuCatalog {
	public const array CONDITIONS = ['dhcp-enabled', 'dhcpv6-enabled', 'wireless-present', 'multi-interface', 'gmirror', 'switch-platform', 'assignable-interfaces'];
	public const string NOT_PORTED = 'Not ported yet';
	public const string INTERFACE_GROUP = 'assigned';

	/** @var list<array{id:string,label:string,icon:string,groups:list<array<string,mixed>>}> */
	public array $sections;

	/** @param list<array{id:string,label:string,icon:string,groups:list<array<string,mixed>>}> $sections */
	public function __construct(array $sections) {
		$ids = [];
		foreach ($sections as $section) {
			foreach ($section['groups'] as $group) {
				foreach ($group['items'] as $item) {
					if (isset($ids[$item['id']]) || !preg_match('/\A[a-z][a-z0-9-]{0,79}\z/', $item['id'])) {
						throw new InvalidArgumentException("The menu item id {$item['id']} is invalid or declared twice.");
					}
					$ids[$item['id']] = true;
					if (isset($item['condition']) && !in_array($item['condition'], self::CONDITIONS, true)) {
						throw new InvalidArgumentException("The menu item {$item['id']} names an unknown condition.");
					}
					if (isset($item['action']) && $item['action'] !== 'logout') {
						throw new InvalidArgumentException("The menu item {$item['id']} names an unknown action.");
					}
				}
			}
		}
		$this->sections = $sections;
	}

	/** The menu shipped with the System. Built once per process. */
	public static function standard(): self {
		static $catalog = null;
		return $catalog ??= new self(self::tree());
	}

	/**
	 * @param array<string,mixed> $permissions the session permission flags (absent or false: not held)
	 * @param list<array<string,mixed>> $registered PageCatalog::navigationFor() of the identity
	 * @param list<array<string,mixed>> $packagePages package pages that declare a menu (id, title, menu, menuTitle, path)
	 * @param list<array<string,mixed>> $servicePages package landing pages offered under Services (id, title)
	 * @return list<array<string,mixed>> sections {id,label,icon,groups:[{id,label,icon,items:[{id,label,path,icon,ported,allowed,external,hint}]}]}
	 */
	public function navigation(array $permissions, MenuFacts $facts, array $registered = [], array $packagePages = [], array $servicePages = []): array {
		$held = static fn(string $flag): bool => $flag === 'always' || ($permissions[$flag] ?? false) === true;
		$byId = [];
		foreach ($registered as $page) {
			if (($page['allowed']['read'] ?? true) !== false) {
				$byId[$page['id']] = $page;
			}
		}
		$extra = $this->packageItems($packagePages, $servicePages);
		$result = [];
		foreach ($this->sections as $section) {
			$groups = [];
			foreach ($section['groups'] as $group) {
				$items = $group['items'];
				if (($group['generated'] ?? false) === true) {
					// Every assigned interface opens the per-interface page (/interfaces/settings?if=<id>).
					$items = array_map(static fn(array $interface): array => self::item('interfaces-' . $interface['id'], $interface['label'], 'fa-ethernet',
						[], ['pageId' => 'interface-settings', 'pagePath' => '/interfaces/settings?if=' . $interface['id']]), $facts->interfaces());
				}
				$added = $extra[$section['id']][$group['id']] ?? [];
				$items = array_merge($items, $added);
				if ($added !== []) {
					// Package entries join the group in the old msort order (natural, case-insensitive, stable).
					usort($items, static fn(array $first, array $second): int => strnatcasecmp($first['label'], $second['label']));
				}
				$out = [];
				foreach ($items as $item) {
					if (isset($item['condition']) && !$facts->holds($item['condition'])) {
						continue;
					}
					$out[] = $this->resolve($item, $held, $byId);
				}
				if ($out !== [] || ($group['generated'] ?? false) === true) {
					$groups[] = ['id' => $group['id'], 'label' => $group['label'], 'icon' => $group['icon'], 'items' => $out];
				}
			}
			$result[] = ['id' => $section['id'], 'label' => $section['label'], 'icon' => $section['icon'], 'groups' => $groups];
		}
		return $result;
	}

	/** @return array<string,mixed> */
	private function resolve(array $item, callable $held, array $registered): array {
		$external = ($item['external'] ?? false) === true;
		if (isset($item['action'])) {
			// A shell action such as Logout: always offered, never a navigation target.
			return ['id' => $item['id'], 'label' => $item['label'], 'path' => null, 'icon' => $item['icon'], 'ported' => true,
				'allowed' => ['read' => true, 'edit' => false], 'external' => false, 'hint' => null, 'action' => $item['action']];
		}
		$ported = $external || $item['targets'] !== [] || isset($item['pageId']);
		$path = $external ? $item['path'] : null;
		$read = $external;
		$edit = false;
		if (!$external && $ported) {
			$candidates = [];
			foreach ($item['targets'] as [$target, $flag, $editFlag]) {
				$candidates[] = [$target, $held($flag), $editFlag !== null && $held($editFlag)];
			}
			// A registered page serves the entry when no listed target is held (its landing page stays the first target).
			if (isset($item['pageId'], $registered[$item['pageId']])) {
				$page = $registered[$item['pageId']];
				$candidates[] = [$item['pagePath'] ?? $page['path'], true, $page['allowed']['edit'] === true];
			}
			$path = $candidates[0][0] ?? null;
			foreach ($candidates as [$target, $may, $mayEdit]) {
				if ($may) {
					$path = $read ? $path : $target;
					$read = true;
					$edit = $edit || $mayEdit;
				}
			}
		}
		$out = ['id' => $item['id'], 'label' => $item['label'], 'path' => $path, 'icon' => $item['icon'], 'ported' => $ported,
			'allowed' => ['read' => $read, 'edit' => $edit], 'external' => $external, 'hint' => $ported ? null : self::NOT_PORTED];
		if (isset($item['related'])) {
			$out['related'] = $item['related'];
		}
		return $out;
	}

	/** @return array<string,array<string,list<array<string,mixed>>>> section id > group id > package items */
	private function packageItems(array $packagePages, array $servicePages): array {
		$sections = [];
		$known = [];
		foreach ($this->sections as $section) {
			$sections[$section['id']] = array_key_last($section['groups']) === null ? '' : ($section['groups'][array_key_last($section['groups'])]['id']);
			foreach ($section['groups'] as $group) {
				$known[$section['id']][$group['id']] = true;
				if ($group['id'] === 'other') {
					$sections[$section['id']] = 'other';
				}
			}
		}
		$labels = [];
		foreach ($packagePages as $page) {
			if (isset($page['menu'])) {
				$label = $page['menuTitle'] ?? $page['title'];
				$labels[$label] = ($labels[$label] ?? 0) + 1;
			}
		}
		$result = [];
		foreach ($packagePages as $page) {
			$section = strtolower((string)($page['menu'] ?? ''));
			if ($section === '' || $section === 'help' || !isset($sections[$section]) || !isset($page['path'])) {
				continue;
			}
			$label = $page['menuTitle'] ?? $page['title'];
			if ($labels[$label] > 1) {
				$label .= ' (' . $page['menu'] . ')';
			}
			// The package's own <group> places the entry; an unknown or absent group falls back to Other (or the section's only group).
			$wanted = strtolower((string)($page['menuGroup'] ?? ''));
			$group = $wanted !== '' && $wanted !== 'session' && isset($known[$section][$wanted]) ? $wanted : $sections[$section];
			$result[$section][$group][] = self::item('package-page-' . $page['id'], $label, 'fa-puzzle-piece', [[$page['path'], 'packages', null]]);
		}
		foreach ($servicePages as $page) {
			$result['services']['other'][] = self::item('package-' . $page['id'], $page['title'], 'fa-puzzle-piece', [['/packages/' . $page['id'], 'packages', null]]);
		}
		return $result;
	}

	/**
	 * @param list<array{string,string,?string}> $targets shell path, permission flag, editor flag: the first held target is the link
	 * @param array<string,mixed> $extra pageId, condition, related, external, path
	 * @return array<string,mixed>
	 */
	private static function item(string $id, string $label, string $icon, array $targets = [], array $extra = []): array {
		return $extra + ['id' => $id, 'label' => $label, 'icon' => $icon, 'targets' => $targets, 'pageId' => null];
	}

	/** @param array<string,mixed> $item */
	private static function help(string $id, string $label, string $icon, string $url): array {
		return self::item($id, $label, $icon, [], ['external' => true, 'path' => $url]);
	}

	/**
	 * Items of a grouped section sorted like the old msort (natural, case-insensitive, stable), then bucketed in group order.
	 * @param array<string,array{string,string}> $groups id > [label, icon] in display order
	 * @param list<array{string,array<string,mixed>}> $items group id and item
	 */
	private static function grouped(array $groups, array $items): array {
		usort($items, static fn(array $first, array $second): int => strnatcasecmp($first[1]['label'], $second[1]['label']));
		$result = [];
		foreach ($groups as $id => [$label, $icon]) {
			$result[] = ['id' => $id, 'label' => $label, 'icon' => $icon,
				'items' => array_column(array_filter($items, static fn(array $entry): bool => $entry[0] === $id), 1)];
		}
		return $result;
	}

	/** One unlabelled group of a section without groups, sorted like the old msort. */
	private static function flat(string $group, string $icon, array $items): array {
		usort($items, static fn(array $first, array $second): int => strnatcasecmp($first['label'], $second['label']));
		return [['id' => $group, 'label' => '', 'icon' => $icon, 'items' => $items]];
	}

	/** @return list<array<string,mixed>> */
	private static function tree(): array {
		$i = self::item(...);
		$advanced = [['/system/advanced/admin', 'adminAccess', null], ['/system/advanced/firewall', 'advancedFirewall', null],
			['/system/advanced/miscellaneous', 'gatewayLoadBalancing', null], ['/system/advanced/network', 'advancedNetwork', null],
			['/system/advanced/performance', 'advancedPerformance', null],
			['/system/advanced/tunables', 'systemTunables', null], ['/system/advanced/notifications', 'advancedNotifications', null]];
		$routing = [['/system/routing/gateways', 'gateways', 'gatewayEditor'], ['/system/routing/routes', 'staticRoutes', 'staticRouteEditor'],
			['/system/routing/groups', 'gatewayGroups', 'gatewayGroupEditor'], ['/system/routing/gateways/edit', 'gatewayEditor', 'gatewayEditor'],
			['/system/routing/routes/edit', 'staticRouteEditor', 'staticRouteEditor'], ['/system/routing/groups/edit', 'gatewayGroupEditor', 'gatewayGroupEditor']];
		$system = self::grouped([
			'general' => ['General', 'fa-gear'], 'access' => ['Access', 'fa-user-shield'],
			'network' => ['Network', 'fa-network-wired'], 'other' => ['Other', 'fa-ellipsis'],
		], [
			['general', $i('system-advanced', 'Advanced', 'fa-sliders', $advanced)],
			['general', $i('system-update', 'Update', 'fa-arrows-rotate', [['/system/update', 'systemUpdate', null], ['/system/update/settings', 'updateSettings', null]])],
			['general', $i('system-general-setup', 'General Setup', 'fa-gear', [['/system/general', 'generalSetup', null]], ['pageId' => 'general-setup'])],
			['general', $i('system-boot-environments', 'Boot Environments', 'fa-hard-drive',
				[['/system/boot-environments', 'bootEnvironments', null]], ['pageId' => 'system-boot-environments'])],
			['general', $i('system-setup-guide', 'Setup Guide', 'fa-wand-magic-sparkles', [['/system/setup-guide', 'setupGuide', null]],
				['pageId' => 'setup-guide'])],
			['general', $i('system-package-manager', 'Package Manager', 'fa-box-open',
				[['/system/packages', 'packagesInstalled', null], ['/system/packages/available', 'packagesAvailable', null],
				['/system/packages/repositories', 'packageRepositories', null], ['/system/packages/install', 'packageInstall', null]])],
			['access', $i('system-certificates', 'Certificates', 'fa-certificate', [['/system/certificates/authorities', 'certificateAuthorities', null],
				['/system/certificates/certificates', 'certificates', null], ['/system/certificates/revocation', 'certificateRevocation', null],
				['/system/certificates/renew', 'certificateRenewal', null]])],
			['access', $i('system-user-manager', 'User Manager', 'fa-users',
				[['/system/user-manager', 'userManager', null], ['/system/user-manager/groups', 'groupManager', null],
				['/system/user-manager/settings', 'userManagerSettings', null], ['/system/user-manager/authservers', 'authServers', null],
				['/system/user-manager/two-factor', 'userManager', null]])],
			['access', $i('system-rest-api', 'REST API', 'fa-code', [['/system/rest-api/settings', 'restApi', null],
				['/system/rest-api/keys', 'allApiKeys', null], ['/system/rest-api/my-keys', 'ownApiKeys', null]],
				['related' => ['/system/rest-api/listeners', '/system/rest-api/guide', '/system/rest-api/explorer']])],
			['access', $i('system-user-password-manager', 'User Password Manager', 'fa-key', [['/system/user-manager/password', 'ownPassword', null]])],
			['network', $i('system-high-availability', 'High Availability', 'fa-clone', [['/system/high-availability', 'highAvailability', null]],
				['pageId' => 'system-high-availability'])],
			['network', $i('system-routing', 'Routing', 'fa-route', $routing)],
		]);
		// The foot of the old System menu, outside the captions: sign out of the session.
		$system[] = ['id' => 'session', 'label' => '', 'icon' => 'fa-right-from-bracket',
			'items' => [$i('system-logout', 'Logout', 'fa-right-from-bracket', [], ['action' => 'logout'])]];
		$interfaces = [
			['id' => '', 'label' => '', 'icon' => 'fa-network-wired', 'items' => [
				$i('interfaces-assignments', 'Assignments', 'fa-diagram-project', [['/interfaces/assignments', 'assignments', null], ['/interfaces', 'interfaces', null],
					['/interfaces/groups', 'interfaceGroups', 'interfaceGroupEditor'],
						['/interfaces/groups/edit', 'interfaceGroupEditor', 'interfaceGroupEditor'], ['/interfaces/ipv6', 'ipv6', null]],
					['related' => ['/interfaces', '/interfaces/groups', '/interfaces/ipv6'], 'condition' => 'assignable-interfaces']),
				$i('interfaces-nic-settings', 'NIC Settings', 'fa-microchip', [['/interfaces/nic-settings', 'nicSettings', null]], ['condition' => 'assignable-interfaces']),
				$i('interfaces-switches', 'Switches', 'fa-table-cells', [], ['condition' => 'switch-platform']),
			]],
			['id' => self::INTERFACE_GROUP, 'label' => '', 'icon' => 'fa-ethernet', 'items' => [], 'generated' => true],
		];
		$firewall = self::flat('', 'fa-shield-halved', [
			$i('firewall-aliases', 'Aliases', 'fa-list', [['/firewall/aliases', 'aliases', 'aliasEditor'], ['/firewall/aliases', 'aliasEditor', 'aliasEditor']]),
			$i('firewall-nat', 'NAT', 'fa-shuffle', [['/firewall/nat/port-forwards', 'portForwards', 'portForwardEditor'],
				['/firewall/nat/port-forwards', 'portForwardEditor', 'portForwardEditor'],
				['/firewall/nat/one-to-one', 'oneToOne', 'oneToOneEditor'], ['/firewall/nat/one-to-one', 'oneToOneEditor', 'oneToOneEditor'],
				['/firewall/nat/outbound', 'nat', 'outboundEditor'], ['/firewall/nat/outbound', 'outboundEditor', 'outboundEditor'],
				['/firewall/nat/npt', 'npt', 'nptEditor'], ['/firewall/nat/npt', 'nptEditor', 'nptEditor']],
				['related' => ['/firewall/nat/port-forwards', '/firewall/nat/one-to-one', '/firewall/nat/outbound', '/firewall/nat/npt']]),
			$i('firewall-rules', 'Rules', 'fa-list-check', [['/firewall', 'firewall', null], ['/firewall', 'nat', null]]),
			$i('firewall-schedules', 'Schedules', 'fa-calendar-days', [], ['pageId' => 'firewall-schedules']),
			$i('firewall-traffic-shaper', 'Traffic Shaper', 'fa-gauge-high', [], ['pageId' => 'firewall-shaper',
				'related' => ['/firewall/shaper/queues', '/firewall/shaper/limiters', '/firewall/shaper/wizards']]),
			$i('firewall-virtual-ips', 'Virtual IPs', 'fa-location-dot',
				[['/firewall/virtual-ips', 'virtualIps', 'virtualIpEditor'], ['/firewall/virtual-ips/edit', 'virtualIpEditor', 'virtualIpEditor']],
				['pageId' => 'virtual-ips']),
		]);
		$services = self::grouped([
			'network' => ['Network', 'fa-network-wired'], 'routing' => ['Routing', 'fa-route'], 'security' => ['Security', 'fa-shield-halved'],
			'proxy' => ['Proxy', 'fa-right-left'], 'monitoring' => ['Monitoring', 'fa-chart-line'], 'other' => ['Other', 'fa-ellipsis'],
		], [
			['security', $i('services-captive-portal', 'Captive Portal', 'fa-id-card-clip', [], ['pageId' => 'services-captive-portal'])],
			['network', $i('services-dns-forwarder', 'DNS Forwarder', 'fa-forward', [], ['pageId' => 'services-dns-forwarder'])],
			['network', $i('services-dns-resolver', 'DNS Resolver', 'fa-globe', [['/services/dns', 'resolver', null], ['/services/dns/advanced', 'dnsAdvanced', null],
				['/services/dns/access-lists', 'dnsAccessLists', null], ['/services/dns/host-overrides/edit', 'dnsHostEditor', 'dnsHostEditor'],
				['/services/dns/domain-overrides/edit', 'dnsDomainEditor', 'dnsDomainEditor']], ['pageId' => 'dns-host-overrides'])],
			['network', $i('services-dhcp-relay', 'DHCP Relay', 'fa-share-nodes', [], ['pageId' => 'dhcp-relay'])],
			['network', $i('services-dhcpv6-relay', 'DHCPv6 Relay', 'fa-share-nodes', [], ['pageId' => 'dhcpv6-relay'])],
			['network', $i('services-dhcp-server', 'DHCP Server', 'fa-server',
				[['/services/dhcp/lan', 'dhcp', null], ['/services/dhcp/lan/mappings/edit', 'dhcpMappingEditor', 'dhcpMappingEditor'],
				['/services/dhcp/settings', 'dhcpSettings', null]], ['condition' => 'dhcp-enabled', 'related' => ['/services/dhcp']])],
			['network', $i('services-dhcpv6-server', 'DHCPv6 Server', 'fa-server', [], ['condition' => 'dhcpv6-enabled', 'pageId' => 'dhcpv6-server'])],
			['network', $i('services-router-advertisement', 'Router Advertisement', 'fa-tower-broadcast', [['/services/router-advertisement/lan', 'routerAdvertisement', null]])],
			['network', $i('services-dynamic-dns', 'Dynamic DNS', 'fa-arrows-rotate', [], ['pageId' => 'services-dynamic-dns'])],
			['routing', $i('services-igmp-proxy', 'IGMP Proxy', 'fa-people-group', [], ['pageId' => 'services-igmp-proxy'])],
			['network', $i('services-ntp', 'NTP', 'fa-clock', [], ['pageId' => 'services-ntp'])],
			['other', $i('services-pppoe-server', 'PPPoE Server', 'fa-plug',
				[['/services/pppoe-server', 'pppoeServer', 'pppoeServerEditor'],
				['/services/pppoe-server/edit', 'pppoeServerEditor', 'pppoeServerEditor']], ['pageId' => 'services-pppoe-server'])],
			['monitoring', $i('services-snmp', 'SNMP', 'fa-chart-line', [], ['pageId' => 'services-snmp'])],
			['other', $i('services-upnp', 'UPnP IGD & PCP', 'fa-plug-circle-bolt', [], ['condition' => 'multi-interface', 'pageId' => 'services-upnp'])],
			['other', $i('services-wake-on-lan', 'Wake-on-LAN', 'fa-power-off', [], ['pageId' => 'services-wake-on-lan'])],
		]);
		$vpn = self::flat('', 'fa-lock', [
			$i('vpn-ipsec', 'IPsec', 'fa-lock', [], ['pageId' => 'vpn-ipsec-tunnels']),
				$i('vpn-openvpn', 'OpenVPN', 'fa-shield-halved', [], ['pageId' => 'vpn-openvpn-servers']),
				$i('vpn-l2tp', 'L2TP', 'fa-link', [['/vpn/l2tp', 'l2tp', null], ['/vpn/l2tp/users', 'l2tpUsers', null]], ['pageId' => 'vpn-l2tp']),
		]);
		$status = self::grouped([
			'overview' => ['Overview', 'fa-gauge-high'], 'network' => ['Network', 'fa-network-wired'], 'vpn' => ['VPN', 'fa-lock'],
			'security' => ['Security', 'fa-shield-halved'], 'traffic' => ['Traffic', 'fa-chart-line'], 'other' => ['Other', 'fa-ellipsis'],
		], [
			['security', $i('status-captive-portal', 'Captive Portal', 'fa-id-card-clip', [], ['pageId' => 'status-captive-portal'])],
			['network', $i('status-carp', 'CARP (failover)', 'fa-clone', [], ['pageId' => 'status-carp'])],
			['overview', $i('status-gateways', 'Gateways', 'fa-route', [['/status/gateways', 'gatewayStatus', null], ['/status/gateways/groups', 'gatewayGroupStatus', null]])],
			['network', $i('status-dhcp-leases', 'DHCP Leases', 'fa-list', [['/status/dhcp-leases', 'dhcpLeases', null]])],
			['network', $i('status-dhcpv6-leases', 'DHCPv6 Leases', 'fa-list', [], ['pageId' => 'status-dhcpv6-leases'])],
			['network', $i('status-dns-resolver', 'DNS Resolver', 'fa-globe', [], ['pageId' => 'status-dns-resolver'])],
			['overview', $i('status-filter-reload', 'Filter Reload', 'fa-arrows-rotate')],
			['overview', $i('status-interfaces', 'Interfaces', 'fa-ethernet')],
			['vpn', $i('status-ipsec', 'IPsec', 'fa-lock', [], ['pageId' => 'status-ipsec'])],
			['network', $i('status-ntp', 'NTP', 'fa-clock', [], ['pageId' => 'status-ntp'])],
			['vpn', $i('status-openvpn', 'OpenVPN', 'fa-shield-halved', [], ['pageId' => 'status-openvpn'])],
			['traffic', $i('status-queues', 'Queues', 'fa-layer-group', [], ['pageId' => 'status-queues'])],
			['overview', $i('status-rest-api', 'REST API', 'fa-code', [], ['pageId' => 'status-restapi'])],
			['overview', $i('status-services', 'Services', 'fa-server', [['/status/services', 'serviceInventory', null]])],
			['overview', $i('status-system-logs', 'System Logs', 'fa-file-lines', [['/status/logs/firewall', 'firewallLogs', null], ['/status/logs/firewall/live', 'liveFirewallLogs', null],
				['/status/logs/firewall/summary', 'firewallLogSummary', null], ['/status/logs/settings', 'logDisplay', null]], ['related' => ['/status/logs/settings']])],
			['traffic', $i('status-traffic-graph', 'Traffic Graph', 'fa-chart-area')],
			['network', $i('status-upnp', 'UPnP IGD & PCP', 'fa-plug-circle-bolt', [], ['condition' => 'multi-interface', 'pageId' => 'status-upnp'])],
			['network', $i('status-wireless', 'Wireless', 'fa-wifi', [], ['condition' => 'wireless-present'])],
		]);
		$diagnostics = self::grouped([
			'tools' => ['Network Tools', 'fa-screwdriver-wrench'], 'tables' => ['Tables & State', 'fa-table-list'],
			'system' => ['System', 'fa-server'], 'power' => ['Power & Reset', 'fa-power-off'], 'other' => ['Other', 'fa-ellipsis'],
		], [
			['tables', $i('diagnostics-arp-table', 'ARP Table', 'fa-table-list', [['/diagnostics/arp', 'arp', null]])],
			['system', $i('diagnostics-authentication', 'Authentication', 'fa-user-check')],
			['system', $i('diagnostics-backup-restore', 'Backup & Restore', 'fa-clock-rotate-left', [['/diagnostics/backup', 'backup', null],
				['/diagnostics/configuration-history', 'configurationHistory', null], ['/diagnostics/backup/import', 'configurationImport', null]])],
			['system', $i('diagnostics-command-prompt', 'Command Prompt', 'fa-terminal')],
			['tools', $i('diagnostics-dns-lookup', 'DNS Lookup', 'fa-magnifying-glass', [['/diagnostics/dns-lookup', 'dnsLookup', null]])],
			['system', $i('diagnostics-edit-file', 'Edit File', 'fa-file-pen')],
			['power', $i('diagnostics-factory-defaults', 'Factory Defaults', 'fa-rotate-left')],
			['system', $i('diagnostics-geom-mirrors', 'GEOM Mirrors', 'fa-clone', [], ['condition' => 'gmirror'])],
			['power', $i('diagnostics-halt-system', 'Halt System', 'fa-power-off')],
			['tables', $i('diagnostics-limiter-info', 'Limiter Info', 'fa-gauge', [], ['pageId' => 'diagnostics-limiter-info'])],
			['tables', $i('diagnostics-ndp-table', 'NDP Table', 'fa-table-list', [['/diagnostics/ndp', 'ndp', null]])],
			['tables', $i('diagnostics-tables', 'Tables', 'fa-table', [['/diagnostics/tables', 'tables', null]])],
			['tools', $i('diagnostics-ping', 'Ping', 'fa-satellite-dish', [['/diagnostics/ping', 'ping', null]])],
			['tools', $i('diagnostics-test-port', 'Test Port', 'fa-plug-circle-check', [['/diagnostics/test-port', 'testPort', null]])],
			['tables', $i('diagnostics-pfinfo', 'pfInfo', 'fa-circle-info', [['/diagnostics/pf-info', 'pfInfo', null]])],
			['tables', $i('diagnostics-pftop', 'pfTop', 'fa-ranking-star', [['/diagnostics/pf-top', 'pfTop', null]])],
			['power', $i('diagnostics-reboot', 'Reboot', 'fa-rotate')],
			['tables', $i('diagnostics-routes', 'Routes', 'fa-route', [['/diagnostics/routes', 'routes', null]])],
			['system', $i('diagnostics-smart-status', 'S.M.A.R.T. Status', 'fa-hard-drive', [['/diagnostics/smart', 'smart', null]])],
			['tables', $i('diagnostics-sockets', 'Sockets', 'fa-plug', [['/diagnostics/sockets', 'sockets', null]])],
			['tables', $i('diagnostics-states', 'States', 'fa-list', [['/diagnostics/states', 'states', null], ['/diagnostics/states/sources', 'sourceTracking', null],
				['/diagnostics/states/reset', 'resetStates', null]])],
			['tables', $i('diagnostics-states-summary', 'States Summary', 'fa-chart-pie', [['/diagnostics/states-summary', 'statesSummary', null]])],
			['system', $i('diagnostics-system-activity', 'System Activity', 'fa-microchip', [['/diagnostics/system-activity', 'systemActivity', null]])],
			['tools', $i('diagnostics-traceroute', 'Traceroute', 'fa-route', [['/diagnostics/traceroute', 'traceroute', null]])],
			['tools', $i('diagnostics-packet-capture', 'Packet Capture', 'fa-fish', [], ['pageId' => 'diagnostics-packet-capture'])],
		]);
		$help = self::flat('', 'fa-circle-question', [
			self::help('help-about', 'About this Page', 'fa-circle-info', 'https://docs.freesense.org/2.0/reference/menu-guide/'),
			self::help('help-bug-database', 'Bug Database', 'fa-bug', 'https://github.com/FreeSense-org/freesense/issues'),
			self::help('help-source-code', 'Source Code', 'fa-code-branch', 'https://github.com/FreeSense-org/freesense'),
			self::help('help-user-forum', 'User Forum', 'fa-comments', 'https://github.com/FreeSense-org/freesense/discussions'),
			self::help('help-documentation', 'Documentation', 'fa-book', 'https://docs.freesense.org'),
			self::help('help-freebsd-handbook', 'FreeBSD Handbook', 'fa-book-open', 'https://docs.freebsd.org/en/books/handbook/'),
		]);
		return [
			['id' => 'dashboard', 'label' => 'Dashboard', 'icon' => 'fa-table-cells-large', 'groups' => [['id' => '', 'label' => '', 'icon' => 'fa-table-cells-large',
				'items' => [$i('dashboard', 'Dashboard', 'fa-table-cells-large', [['/dashboard', 'dashboard', null], ['/overview', 'always', null]],
					['related' => ['/', '/overview']])]]]],
			['id' => 'system', 'label' => 'System', 'icon' => 'fa-gear', 'groups' => $system],
			['id' => 'interfaces', 'label' => 'Interfaces', 'icon' => 'fa-network-wired', 'groups' => $interfaces],
			['id' => 'firewall', 'label' => 'Firewall', 'icon' => 'fa-shield-halved', 'groups' => $firewall],
			['id' => 'services', 'label' => 'Services', 'icon' => 'fa-server', 'groups' => $services],
			['id' => 'vpn', 'label' => 'VPN', 'icon' => 'fa-lock', 'groups' => $vpn],
			['id' => 'status', 'label' => 'Status', 'icon' => 'fa-chart-line', 'groups' => $status],
			['id' => 'diagnostics', 'label' => 'Diagnostics', 'icon' => 'fa-stethoscope', 'groups' => $diagnostics],
			['id' => 'help', 'label' => 'Help', 'icon' => 'fa-circle-question', 'groups' => $help],
		];
	}
}
