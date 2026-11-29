<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Accounts;

/**
 * The privileges an administrator can assign: the page grants the management API checks (ApiPermission), the grants
 * installed packages register, and the special ones (user-*, system-*). A privilege id found in the configuration that
 * is not in the catalogue is kept as it is and shown as unknown; it can be removed but not newly assigned.
 */
final readonly class PrivilegeCatalog {
	public const string ROOT_WARNING = 'This privilege gives the user administrator capabilities on the appliance.';

	/** page grant => menu path, as the menus show it (every grant ApiPermission checks) */
	private const array CORE = [
		'page-dashboard-all' => 'Dashboard',
		'page-status-interfaces' => 'Status > Interfaces',
		'page-status-gateways' => 'Status > Gateways',
		'page-status-gatewaygroups' => 'Status > Gateway Groups',
		'page-status-dhcpleases' => 'Status > DHCP Leases',
		'page-status-openvpn' => 'Status > OpenVPN',
		'page-openvpn-server' => 'VPN > OpenVPN > Servers',
		'page-openvpn-client' => 'VPN > OpenVPN > Clients',
		'page-openvpn-csc' => 'VPN > OpenVPN > Client Specific Overrides',
		'page-vpn-ipsec' => 'VPN > IPsec > Tunnels',
		'page-vpn-ipsec-editphase1' => 'VPN > IPsec > Edit Phase 1',
		'page-vpn-ipsec-editphase2' => 'VPN > IPsec > Edit Phase 2',
		'page-vpn-ipsec-mobile' => 'VPN > IPsec > Mobile Clients',
		'page-vpn-ipsec-listkeys' => 'VPN > IPsec > Pre-Shared Keys',
		'page-vpn-ipsec-editkeys' => 'VPN > IPsec > Edit Pre-Shared Keys',
		'page-vpn-ipsec-settings' => 'VPN > IPsec > Advanced Settings',
		'page-status-ipsec' => 'Status > IPsec',
		'page-status-ipsec-leases' => 'Status > IPsec > Leases',
		'page-status-ipsec-sad' => 'Status > IPsec > SADs',
		'page-status-ipsec-spd' => 'Status > IPsec > SPDs',
		'page-status-dhcpv6leases' => 'Status > DHCPv6 Leases',
		'page-status-restapi' => 'Status > REST API',
		'page-status-services' => 'Status > Services',
		'page-system-advanced-admin' => 'System > Advanced > Admin Access',
		'page-system-advanced-firewall' => 'System > Advanced > Firewall & NAT',
		'page-system-advanced-misc' => 'System > Advanced > Miscellaneous',
		'page-system-advanced-notifications' => 'System > Advanced > Notifications',
		'page-system-advanced-network' => 'System > Advanced > Networking',
		'page-system-advanced-performance' => 'System > Advanced > Performance',
		'page-system-advanced-sysctl' => 'System > Advanced > System Tunables',
		'page-system-update' => 'System > Update > System Update',
		'page-system-update-settings' => 'System > Update > Settings',
		'page-system-boot-environments' => 'System > Boot Environments',
		'page-system-hasync' => 'System > High Availability Sync',
		'page-system-packagemanager' => 'System > Package Manager > Available Packages',
		'page-system-packagemanager-installed' => 'System > Package Manager > Installed Packages',
		'page-system-packagemanager-repositories' => 'System > Package Manager > Repositories',
		'page-system-packagemanager-installpackage' => 'System > Package Manager > Install Package',
		'page-system-camanager' => 'System > Certificates > Authorities',
		'page-system-certmanager' => 'System > Certificates > Certificates',
		'page-system-crlmanager' => 'System > Certificates > Revocation',
		'page-system-certmanager-renew' => 'System > Certificates > Renew',
		'page-diagnostics-crash-reporter' => 'Diagnostics > Crash Reporter',
		'page-system-generalsetup' => 'System > General Setup',
		'page-system-gateways' => 'System > Routing > Gateways',
		'page-system-gateways-editgateway' => 'System > Routing > Gateways > Edit',
		'page-system-gatewaygroups' => 'System > Routing > Gateway Groups',
		'page-system-gateways-editgatewaygroups' => 'System > Routing > Gateway Groups > Edit',
		'page-system-staticroutes' => 'System > Routing > Static Routes',
		'page-system-staticroutes-editroute' => 'System > Routing > Static Routes > Edit',
		'page-system-restapi' => 'System > REST API',
		'page-system-restapi-explorer' => 'System > REST API > API Explorer',
		'page-system-restapi-keys' => 'System > REST API access',
		'page-system-usermanager' => 'System > User Manager > Users',
		'page-system-groupmanager' => 'System > User Manager > Groups',
		'page-system-usermanager-addprivs' => 'System > User Manager > Add privileges',
		'page-system-usermanager-settings' => 'System > User Manager > Settings',
		'page-system-authservers' => 'System > User Manager > Authentication Servers',
		'page-system-usermanager-passwordmg' => 'System > User Manager > Password',
		'page-diagnostics-configurationhistory' => 'Diagnostics > Configuration History',
		'page-diagnostics-dns' => 'Diagnostics > DNS Lookup',
		'page-diagnostics-arptable' => 'Diagnostics > ARP Table',
		'page-diagnostics-ndptable' => 'Diagnostics > NDP Table',
		'page-diagnostics-smart' => 'Diagnostics > S.M.A.R.T. Status',
		'page-diagnostics-sockets' => 'Diagnostics > Sockets',
		'page-diagnostics-system-activity' => 'Diagnostics > System Activity',
		'page-diagnostics-tables' => 'Diagnostics > pf Tables',
		'page-diagnostics-logs-firewall' => 'Status > System Logs > Firewall',
		'page-diagnostics-logs-firewall-dynamic' => 'Status > System Logs > Firewall (live)',
		'page-diagnostics-logs-firewall-summary' => 'Status > System Logs > Firewall summary',
		'page-diagnostics-logs-settings' => 'Status > System Logs > Settings',
		'page-diagnostics-pf-info' => 'Diagnostics > pf Info',
		'page-diagnostics-ping' => 'Diagnostics > Ping',
		'page-diagnostics-resetstate' => 'Diagnostics > Reset States',
		'page-diagnostics-routingtables' => 'Diagnostics > Routes',
		'page-diagnostics-showstates' => 'Diagnostics > States',
		'page-diagnostics-sourcetracking' => 'Diagnostics > Source Tracking',
		'page-diagnostics-statessummary' => 'Diagnostics > States Summary',
		'page-diagnostics-system-pftop' => 'Diagnostics > pfTop',
		'page-diagnostics-testport' => 'Diagnostics > Test Port',
		'page-diagnostics-traceroute' => 'Diagnostics > Traceroute',
		'page-firewall-alias-edit' => 'Firewall > Aliases > Edit',
		'page-firewall-aliases' => 'Firewall > Aliases',
		'page-firewall-nat-1-1' => 'Firewall > NAT > 1:1',
		'page-firewall-nat-1-1-edit' => 'Firewall > NAT > 1:1 > Edit',
		'page-firewall-nat-outbound' => 'Firewall > NAT > Outbound',
		'page-firewall-nat-outbound-edit' => 'Firewall > NAT > Outbound > Edit',
		'page-firewall-nat-portforward' => 'Firewall > NAT > Port Forward',
		'page-firewall-nat-portforward-edit' => 'Firewall > NAT > Port Forward > Edit',
		'page-firewall-rules' => 'Firewall > Rules',
		'page-firewall-rules-edit' => 'Firewall > Rules > Edit',
		'page-firewall-virtualipaddress-edit' => 'Firewall > Virtual IPs > Edit',
		'page-firewall-virtualipaddresses' => 'Firewall > Virtual IPs',
		'page-interfaces' => 'Interfaces > WAN and LAN settings',
		'page-interfaces-assignnetworkports' => 'Interfaces > Assignments',
		'page-interfaces-groups' => 'Interfaces > Groups',
		'page-interfaces-groups-edit' => 'Interfaces > Groups > Edit',
		'page-status-carp' => 'Status > CARP',
		'page-interfaces-vxlan' => 'Interfaces > VXLANs', 'page-interfaces-vxlan-edit' => 'Interfaces > VXLANs > Edit',
		'page-interfaces-gre' => 'Interfaces > GREs', 'page-interfaces-gre-edit' => 'Interfaces > GREs > Edit',
		'page-interfaces-gif' => 'Interfaces > GIFs', 'page-interfaces-gif-edit' => 'Interfaces > GIFs > Edit',
		'page-interfaces-bridge' => 'Interfaces > Bridges', 'page-interfaces-bridge-edit' => 'Interfaces > Bridges > Edit',
		'page-interfaces-lagg' => 'Interfaces > LAGGs', 'page-interfaces-lagg-edit' => 'Interfaces > LAGGs > Edit',
		'page-interfaces-vlan' => 'Interfaces > VLANs', 'page-interfaces-vlan-edit' => 'Interfaces > VLANs > Edit',
		'page-interfaces-qinq' => 'Interfaces > QinQs', 'page-interfaces-qinq-edit' => 'Interfaces > QinQs > Edit',
		'page-interfaces-nicsettings' => 'Interfaces > NIC Settings',
		'page-services-dhcpserver' => 'Services > DHCP Server',
		'page-services-dhcpserver-editstaticmapping' => 'Services > DHCP Server > Static mapping',
		'page-services-dhcpserver-settings' => 'Services > DHCP Server > Settings',
		'page-services-dhcpv6server' => 'Services > DHCPv6 Server',
		'page-services-dhcpserverv6-editstaticmapping' => 'Services > DHCPv6 Server > Static mapping',
		'page-services-dhcpv6server-settings' => 'Services > DHCPv6 Server > Settings',
		'page-services-dhcprelay' => 'Services > DHCP Relay',
		'page-services-dhcpv6relay' => 'Services > DHCPv6 Relay',
		'page-services-dnsresolver' => 'Services > DNS Resolver',
		'page-services-dnsresolver-acls' => 'Services > DNS Resolver > Access Lists',
		'page-services-dnsresolver-advanced' => 'Services > DNS Resolver > Advanced',
		'page-services-dnsresolver-editdomainoverride' => 'Services > DNS Resolver > Domain override',
		'page-services-dnsresolver-edithost' => 'Services > DNS Resolver > Host override',
		'page-services-router-advertisement' => 'Services > Router Advertisement',
		'page-services-ntpd' => 'Services > NTP > Settings',
		'page-services-ntpd-acls' => 'Services > NTP > ACLs',
		'page-services-ntpd-gps' => 'Services > NTP > Serial GPS',
		'page-services-ntpd-pps' => 'Services > NTP > PPS',
		'page-status-ntp' => 'Status > NTP',
		'page-status-dns-resolver' => 'Status > DNS Resolver',
		'page-interfaces-ppps' => 'Interfaces > PPPs',
		'page-interfaces-ppps-edit' => 'Interfaces > PPPs > Edit',
		'page-services-pppoeserver' => 'Services > PPPoE Server',
		'page-services-pppoeserver-edit' => 'Services > PPPoE Server > Edit',
		'page-vpn-vpnl2tp' => 'VPN > L2TP',
		'page-vpn-vpnl2tp-users' => 'VPN > L2TP > Users',
		'page-vpn-vpnl2tp-users-edit' => 'VPN > L2TP > Users > Edit',
		'page-diagnostics-logs-pptpvpn' => 'Status > System Logs > PPPoE/L2TP Server',
	];

	/** id => [label, description, administrator-capable] */
	private const array SPECIAL = [
		'page-all' => ['WebCfg - All pages', 'Allow access to all pages (administrator).', true],
		'page-system-login-logout' => ['WebCfg - System: Login / Logout', 'Allow sign-in and sign-out, and the dashboard.', false],
		'user-config-readonly' => ['User - Config: Deny Config Write', 'If present, ignores requests from this user to change the configuration.', false],
		'user-shell-access' => ['User - System: Shell account access', 'The user can sign in with a shell, for example through SSH.', true],
		'user-copy-files' => ['User - System: Copy files (scp)', 'The user can copy files onto the appliance with SCP or SFTP.', true],
		'user-copy-files-chroot' => ['User - System: Copy files to home directory (chrooted scp)', 'The user can copy files to the home directory. Needs a manual chroot setup.', false],
		'user-ssh-tunnel' => ['User - System: SSH tunneling', 'The user can sign in for SSH tunneling without a shell.', false],
		'user-ipsec-xauth-dialin' => ['User - VPN: IPsec xauth Dialin', 'The user can dial in through IPsec xauth.', false],
		'user-l2tp-dialin' => ['User - VPN: L2TP Dialin', 'The user can dial in through L2TP.', false],
		'user-pppoe-dialin' => ['User - VPN: PPPoE Dialin', 'The user can dial in through PPPoE.', false],
		'user-services-captiveportal-login' => ['User - Services: Captive Portal login', 'The user can sign in on the captive portal.', false],
		'user-view-notices' => ['User - Notices: View', 'The user can view system notices.', false],
		'user-view-clear-notices' => ['User - Notices: View and Clear', 'The user can view and clear system notices.', false],
		'system-xmlrpc-ha-sync' => ['System - HA node sync', 'Allow this user to authenticate for HA synchronisation.', true],
		'page-openvpn-server-advanced' => ['WebCfg - OpenVPN: Servers Edit Advanced', "Allow edit access to the 'OpenVPN: Servers' Advanced settings field.", true],
		'page-openvpn-client-advanced' => ['WebCfg - OpenVPN: Clients Edit Advanced', "Allow edit access to the 'OpenVPN: Clients' Advanced settings field.", true],
		'page-openvpn-csc-advanced' => ['WebCfg - OpenVPN: Client Specific Override Edit Advanced',
			"Allow edit access to the 'OpenVPN: Client Specific Override' advanced settings field.", true],
	];

	/** @var array<string,array{label:string,description:string,warning?:string}> */
	private array $entries;

	/** @param array<string,array{label:string,description:string,warning?:string}> $entries */
	public function __construct(array $entries) {
		$this->entries = $entries;
	}

	/**
	 * @param list<array{grant:string,title:string}> $packageGrants one entry per installed package registration
	 */
	public static function standard(array $packageGrants = []): self {
		$entries = [];
		foreach (self::CORE as $id => $label) {
			$entries[$id] = ['label' => $label, 'description' => 'Allow access to ' . $label . '.'];
		}
		foreach (self::SPECIAL as $id => [$label, $description, $warning]) {
			$entries[$id] = ['label' => $label, 'description' => $description] + ($warning ? ['warning' => self::ROOT_WARNING] : []);
		}
		foreach ($packageGrants as $package) {
			if (preg_match('/\Apage-[a-z0-9-]+\z/', $package['grant']) === 1 && !isset($entries[$package['grant']])) {
				$entries[$package['grant']] = ['label' => 'Package: ' . $package['title'],
					'description' => 'Allow access to the ' . $package['title'] . ' package pages.'];
			}
		}
		ksort($entries);
		return new self($entries);
	}

	public function known(string $id): bool {
		return isset($this->entries[$id]);
	}

	public function label(string $id): string {
		return $this->entries[$id]['label'] ?? $id;
	}

	public function warning(string $id): ?string {
		return $this->entries[$id]['warning'] ?? null;
	}

	/** @return list<string> */
	public function ids(): array {
		return array_keys($this->entries);
	}

	/** @return list<array{id:string,label:string,description:string,warning?:string,held:bool}> */
	public function assignable(PrivilegeHolder $caller): array {
		$list = [];
		foreach ($this->entries as $id => $entry) {
			$list[] = ['id' => (string)$id] + $entry + ['held' => $caller->missing([(string)$id]) === []];
		}
		usort($list, static fn(array $a, array $b): int => strcasecmp($a['label'], $b['label']));
		return $list;
	}

	/** One row for an effective privileges table. @return array{id:string,label:string,known:bool,warning?:string} */
	public function describe(string $id): array {
		return ['id' => $id, 'label' => $this->label($id), 'known' => $this->known($id)]
			+ (($warning = $this->warning($id)) === null ? [] : ['warning' => $warning]);
	}
}
