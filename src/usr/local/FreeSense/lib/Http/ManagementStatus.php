<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use FreeSense\Http\Interfaces\NicStatusRoutes;
use DOMDocument;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Network\Nic\NicStatusFactory;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Web\InterfaceWidget;

/* Authorized identity and snapshot representations shared by both management entry points. */
final class ManagementStatus {
	public static function session(ApiIdentity $identity, bool $packages, ?bool $socketAvailable = null, array $servicePages = [],
		bool $states = false, bool $logs = false, array $packagePages = [], bool $liveLogs = false, bool $gatewayStatus = false,
			bool $dashboard = false, ?array $browserTitle = null, ?array $account = null, array $pages = [],
			?MenuFacts $menu = null, ?array $setupGuide = null): ManagementResponse {
		$data = ['authenticated' => true, 'permissions' => [
			'interfaces' => $identity->allows(ApiPermission::Interfaces), 'firewall' => $identity->allows(ApiPermission::FirewallRules),
			'nat' => $identity->allows(ApiPermission::OutboundNat), 'packages' => $packages,
			'wan' => $identity->allows(ApiPermission::WanSettings), 'resolver' => $identity->allows(ApiPermission::Resolver),
			'dhcp' => $identity->allows(ApiPermission::Dhcp), 'ipv6' => $identity->allows(ApiPermission::StaticIpv6Settings),
			'aliases' => $identity->allows(ApiPermission::Aliases), 'aliasEditor' => $identity->allows(ApiPermission::EditAliases),
			'portForwards' => $identity->allows(ApiPermission::PortForwards), 'portForwardEditor' => $identity->allows(ApiPermission::EditPortForward)]];
		if ($browserTitle !== null) $data['browserTitle'] = $browserTitle;
		// An administrator with all pages only: the guide is offered in the menu, and opens at sign-in while it waits.
		if ($setupGuide !== null) {
			$data['permissions']['setupGuide'] = true;
			$data['setupGuide'] = $setupGuide;
		}
		if ($account !== null) $data['account'] = $account;
		if ($account !== null && $identity->allows(ApiPermission::AllApiKeys)) $data['permissions']['allApiKeys'] = true;
		if ($account !== null && $identity->allows(ApiPermission::OwnApiKeys)) $data['permissions']['ownApiKeys'] = true;
		if ($identity->allows(ApiPermission::AdminAccess)) $data['permissions']['adminAccess'] = true;
		if ($identity->allows(ApiPermission::RestApiSettings)) $data['permissions']['restApi'] = true;
		if ($identity->allows(ApiPermission::RestApiStatus)) $data['permissions']['restApiStatus'] = true;
		if ($identity->allows(ApiPermission::RestApiExplorer)) $data['permissions']['restApiExplorer'] = true;
		if ($identity->allows(ApiPermission::AdvancedFirewall)) $data['permissions']['advancedFirewall'] = true;
		if ($identity->allows(ApiPermission::AdvancedNotifications)) $data['permissions']['advancedNotifications'] = true;
		if ($identity->allows(ApiPermission::AdvancedNetwork)) $data['permissions']['advancedNetwork'] = true;
		if ($identity->allows(ApiPermission::SystemTunables)) $data['permissions']['systemTunables'] = true;
		if ($identity->allows(ApiPermission::AdvancedPerformance)) $data['permissions']['advancedPerformance'] = true;
		if ($identity->allows(ApiPermission::SystemUpdate)) $data['permissions']['systemUpdate'] = true;
		if ($identity->allows(ApiPermission::UpdateSettings)) $data['permissions']['updateSettings'] = true;
		if ($identity->allows(ApiPermission::BootEnvironments)) $data['permissions']['bootEnvironments'] = true;
		if ($identity->allows(ApiPermission::PackagesInstalled)) $data['permissions']['packagesInstalled'] = true;
		if ($identity->allows(ApiPermission::PackagesAvailable)) $data['permissions']['packagesAvailable'] = true;
		if ($identity->allows(ApiPermission::PackageRepositories)) $data['permissions']['packageRepositories'] = true;
		if ($identity->allows(ApiPermission::PackageInstall)) $data['permissions']['packageInstall'] = true;
		if ($identity->allows(ApiPermission::HaSync)) $data['permissions']['highAvailability'] = true;
		if ($identity->allows(ApiPermission::UserManagerSettings)) $data['permissions']['userManagerSettings'] = true;
		if ($identity->allows(ApiPermission::AuthServers)) $data['permissions']['authServers'] = true;
		if ($identity->allows(ApiPermission::CertificateAuthorities)) $data['permissions']['certificateAuthorities'] = true;
		if ($identity->allows(ApiPermission::Certificates)) $data['permissions']['certificates'] = true;
		if ($identity->allows(ApiPermission::Revocation)) $data['permissions']['certificateRevocation'] = true;
		if ($identity->allows(ApiPermission::CertificateRenewal)) $data['permissions']['certificateRenewal'] = true;
		if ($identity->allows(ApiPermission::CrashReporter)) $data['permissions']['crashReporter'] = true;
		if ($identity->allows(ApiPermission::AdvancedMisc)) $data['permissions']['gatewayLoadBalancing'] = true;
		if ($identity->allows(ApiPermission::GeneralSetup)) $data['permissions']['generalSetup'] = true;
		if ($dashboard) $data['permissions']['dashboard'] = true;
		if ($identity->allows(ApiPermission::Notices)) $data['permissions']['notices'] = true;
		if ($identity->allows(ApiPermission::EditNotices)) $data['permissions']['noticesEditor'] = true;
		if ($identity->allows(ApiPermission::EasyRule)) $data['permissions']['easyRule'] = true;
		if ($identity->allows(ApiPermission::OneToOne)) $data['permissions']['oneToOne'] = true;
		if ($identity->allows(ApiPermission::EditOneToOne)) $data['permissions']['oneToOneEditor'] = true;
		if ($identity->allows(ApiPermission::Npt)) $data['permissions']['npt'] = true;
		if ($identity->allows(ApiPermission::EditNpt)) $data['permissions']['nptEditor'] = true;
		if ($identity->allows(ApiPermission::EditOutboundMapping)) {
			$data['permissions']['outboundEditor'] = true;
		}
		if ($socketAvailable !== null) {
			$data['liveStatistics'] = $socketAvailable;
		}
		if ($identity->allows(ApiPermission::DhcpRegistration)) { $data['permissions']['dhcpSettings'] = true; }
		if ($identity->allows(ApiPermission::DhcpMappingEditor)) {
			$data['permissions']['dhcpMappingEditor'] = true;
		}
		if ($identity->allows(ApiPermission::Assignments)) {
			$data['permissions']['assignments'] = true;
		}
		if ($identity->allows(ApiPermission::DnsAccessLists)) $data['permissions']['dnsAccessLists'] = true;
		if ($identity->allows(ApiPermission::NicSettings)) $data['permissions']['nicSettings'] = true;
		if ($identity->allows(ApiPermission::UserManager)) $data['permissions']['userManager'] = true;
		if ($identity->allows(ApiPermission::GroupManager)) $data['permissions']['groupManager'] = true;
		if ($identity->allows(ApiPermission::UserPrivileges)) $data['permissions']['userPrivileges'] = true;
		if ($identity->localAccount && $identity->allows(ApiPermission::OwnPasswordPage)) $data['permissions']['ownPassword'] = true;
		// Account > Security: every signed-in local account manages its own second factor.
		if ($identity->session && $identity->localAccount) $data['permissions']['twoFactor'] = true;
		if ($identity->allows(ApiPermission::DnsAdvanced)) $data['permissions']['dnsAdvanced'] = true;
		if ($identity->allows(ApiPermission::Backup)) $data['permissions']['backup'] = true;
		if ($identity->allows(ApiPermission::ConfigurationHistory)) $data['permissions']['configurationHistory'] = true;
		if ($identity->allows(ApiPermission::RestoreConfigurationHistory) && $identity->allows(ApiPermission::EditUserManager)) {
			$data['permissions']['configurationImport'] = true;
		}
		if ($identity->allows(ApiPermission::DhcpLeases)) $data['permissions']['dhcpLeases'] = true;
		if ($identity->allows(ApiPermission::DnsDomainEditor)) $data['permissions']['dnsDomainEditor'] = true;
		if ($identity->allows(ApiPermission::DnsHostEditor)) {
			$data['permissions']['dnsHostEditor'] = true;
		}
		if ($identity->allows(ApiPermission::Gateways)) $data['permissions']['gateways'] = true;
		if ($identity->allows(ApiPermission::GatewayEditor)) $data['permissions']['gatewayEditor'] = true;
		if ($identity->allows(ApiPermission::GatewayGroups)) $data['permissions']['gatewayGroups'] = true;
		if ($identity->allows(ApiPermission::GatewayGroupEditor)) $data['permissions']['gatewayGroupEditor'] = true;
		if ($identity->allows(ApiPermission::StaticRoutes)) $data['permissions']['staticRoutes'] = true;
		if ($identity->allows(ApiPermission::StaticRouteEditor)) $data['permissions']['staticRouteEditor'] = true;
		if ($identity->allows(ApiPermission::VirtualIps)) { $data['permissions']['virtualIps'] = true; }
		if ($identity->allows(ApiPermission::VirtualIpEditor)) { $data['permissions']['virtualIpEditor'] = true; }
		if ($identity->allows(ApiPermission::InterfaceGroups)) {
			$data['permissions']['interfaceGroups'] = true;
		}
		if ($identity->allows(ApiPermission::InterfaceGroupEditor)) {
			$data['permissions']['interfaceGroupEditor'] = true;
		}
		if ($identity->allows(ApiPermission::RouterAdvertisement)) {
			$data['permissions']['routerAdvertisement'] = true;
		}
		if ($identity->allows(ApiPermission::DiagnosticRoutes)) $data['permissions']['routes'] = true;
		if ($identity->allows(ApiPermission::SystemActivity)) $data['permissions']['systemActivity'] = true;
		if ($identity->allows(ApiPermission::Smart)) $data['permissions']['smart'] = true;
		if ($identity->allows(ApiPermission::Tables)) $data['permissions']['tables'] = true;
		if ($identity->allows(ApiPermission::ArpTable)) $data['permissions']['arp'] = true;
		if ($identity->allows(ApiPermission::NdpTable)) $data['permissions']['ndp'] = true;
		if ($identity->allows(ApiPermission::SocketTable)) $data['permissions']['sockets'] = true;
		if ($identity->allows(ApiPermission::PfInfo)) $data['permissions']['pfInfo'] = true;
		if ($identity->allows(ApiPermission::PfTop)) $data['permissions']['pfTop'] = true;
		if ($identity->allows(ApiPermission::StatesSummary)) $data['permissions']['statesSummary'] = true;
		if ($identity->allows(ApiPermission::SourceTracking)) $data['permissions']['sourceTracking'] = true;
		if ($identity->allows(ApiPermission::RunPing)) $data['permissions']['ping'] = true;
		if ($identity->allows(ApiPermission::RunTraceroute)) $data['permissions']['traceroute'] = true;
		if ($identity->allows(ApiPermission::RunTestPort)) $data['permissions']['testPort'] = true;
		if ($identity->allows(ApiPermission::ResetStates)) $data['permissions']['resetStates'] = true;
		if ($identity->allows(ApiPermission::DnsLookup)) $data['permissions']['dnsLookup'] = true;
		if ($gatewayStatus) $data['permissions']['gatewayStatus'] = true;
		if ($identity->allows(ApiPermission::ServiceInventory)) $data['permissions']['serviceInventory'] = true;
		if ($identity->allows(ApiPermission::WirelessStatus)) $data['permissions']['wirelessStatus'] = true;
		if ($identity->allows(ApiPermission::GatewayGroupStatus)) $data['permissions']['gatewayGroupStatus'] = true;
		if ($states) {
			$data['permissions']['states'] = true;
		}
		if ($identity->allows(ApiPermission::LogDisplay)) $data['permissions']['logDisplay'] = true;
		if ($identity->allows(ApiPermission::SystemLogs)) $data['permissions']['systemLogs'] = true;
		if ($identity->allows(ApiPermission::PackageLogs)) $data['permissions']['packageLogs'] = true;
		if ($identity->allows(ApiPermission::PppLogs)) $data['permissions']['pppLogs'] = true;
		if ($liveLogs) $data['permissions']['liveFirewallLogs'] = true;
		if ($identity->allows(ApiPermission::FirewallLogSummary)) $data['permissions']['firewallLogSummary'] = true;
		if ($logs) {
			$data['permissions']['firewallLogs'] = true;
		}
		if ($pages) {
			$data['pages'] = $pages;
		}
		$data['navigation'] = NavigationDefinition::standard()->navigation($data['permissions'], $menu ?? new DocumentMenuFacts(new DOMDocument()), $pages, $packagePages, $servicePages);
		if ($packagePages) {
			$data['packagePages'] = $packagePages;
		}
		if ($servicePages) {
			$data['servicePages'] = $servicePages;
		}
		return new ManagementResponse(200, ['data' => $data]);
	}

	public static function interfaces(ManagementRoute $route, string $path, array $query, DOMDocument $doc,
		ApiIdentity $identity, ?SnapshotCollector $collector = null): ManagementResponse {
		$routes = new NicStatusRoutes(NicStatusFactory::fromDocument($doc, $collector), $identity->mayReadInterfaceStatus(...));
		if ($route === ManagementRoute::InterfaceWidget) {
			$widget = new InterfaceWidget($routes);
			$name = $query['name'] ?? '';
			return new ManagementResponse(200, $name === '' ? $widget->listing() : $widget->detail($name), 'text/html');
		}
		[$status, $body] = $routes->handle('GET', $path, $query);
		return new ManagementResponse($status, $body);
	}
}
