<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth;

/* Each operation checks the owner's grants and the issuing credential's scope independently. */
enum ApiPermission: string {
	case AdvancedFirewall = 'system.advanced-firewall';
	case EditAdvancedFirewall = 'system.advanced-firewall:write';
	case AdvancedNetwork = 'system.advanced-network';
	case EditAdvancedNetwork = 'system.advanced-network:write';
	case SystemTunables = 'system.advanced-sysctl';
	case EditSystemTunables = 'system.advanced-sysctl:write';
	case AdvancedPerformance = 'system.advanced-performance';
	case EditAdvancedPerformance = 'system.advanced-performance:write';
	case AdminAccess = 'system.settings';
	case EditAdminAccess = 'system.settings:write';
	case AdvancedNotifications = 'system.advanced-notifications';
	case EditAdvancedNotifications = 'system.advanced-notifications:write';
	case BootEnvironments = 'system.boot-environments';
	case EditBootEnvironments = 'system.boot-environments:write';
	case HaSync = 'system.hasync';
	case EditHaSync = 'system.hasync:write';
	case ApplyHaSync = 'system.hasync.apply:write';
	case PackagesInstalled = 'system.packages.installed';
	case PackagesAvailable = 'system.packages.available';
	case PackageRepositories = 'system.packages.repositories';
	case EditPackageRepositories = 'system.packages.repositories:write';
	case PackageInstall = 'system.packages.install';
	case EditPackageInstall = 'system.packages.install:write';
	case SystemUpdate = 'system.update';
	case EditSystemUpdate = 'system.update:write';
	case UpdateSettings = 'system.update-settings';
	case EditUpdateSettings = 'system.update-settings:write';
	case CertificateAuthorities = 'system.camanager';
	case EditCertificateAuthorities = 'system.camanager:write';
	case Certificates = 'system.certmanager';
	case EditCertificates = 'system.certmanager:write';
	case Revocation = 'system.crlmanager';
	case EditRevocation = 'system.crlmanager:write';
	case CertificateRenewal = 'system.certmanager-renew';
	case CertificateRenewalReview = 'system.certmanager-renew:review';
	case EditCertificateRenewal = 'system.certmanager-renew:write';
	case CrashReporter = 'diagnostics.crash-reporter';
	case EditCrashReporter = 'diagnostics.crash-reporter:write';
	case SetupGuide = 'system.setup-guide';
	case EditSetupGuide = 'system.setup-guide:write';
	case GeneralSetup = 'system.general';
	case EditGeneralSetup = 'system.general:write';
	case AdvancedMisc = 'system.advanced-misc';
	case EditAdvancedMisc = 'system.advanced-misc:write';
	case SystemStatus = 'system';
	case Notices = 'system.notices';
	case EditNotices = 'system.notices:write';
	case Dashboard = 'dashboard';
	case EditOwnDashboard = 'dashboard.personal:write';
	case EditOwnAppearance = 'appearance.personal:write';
	case EditOwnProfile = 'profile.personal:write';
	case OwnTwoFactor = 'two-factor.personal:write';
	case AllApiKeys = 'api-keys.all:read';
	case RevokeApiKey = 'api-keys.all:write';
	case OwnApiKeys = 'api-keys.personal:read';
	case CreateAdminApiKey = 'api-keys.issue-admin:write';
	case CreateOwnApiKey = 'api-keys.issue:write';
	case RevokeOwnApiKeys = 'api-keys.personal:write';
	case RestApiSettings = 'system.restapi';
	case EditRestApiSettings = 'system.restapi:write';
	case RestApiStatus = 'status.restapi';
	case RestApiExplorer = 'system.restapi.explorer';
	case GatewayGroups = 'routing.groups';
	case GatewayGroupEditor = 'routing.groups.edit';
	case ManageGatewayGroups = 'routing.groups:write';
	case WriteGatewayGroup = 'routing.groups.edit:write';
	case Gateways = 'routing.gateways';
	case GatewayEditor = 'routing.gateways.edit';
	case ManageGateways = 'routing.gateways:write';
	case WriteGateway = 'routing.gateways.edit:write';
	case StaticRoutes = 'routing.routes';
	case StaticRouteEditor = 'routing.routes.edit';
	case ManageStaticRoutes = 'routing.routes:write';
	case WriteStaticRoute = 'routing.routes.edit:write';
	case VirtualIps = 'firewall.virtual-ips';
	case VirtualIpEditor = 'firewall.virtual-ips.edit';
	case EditVirtualIp = 'firewall.virtual-ips.edit:write';
	case ManageVirtualIps = 'firewall.virtual-ips.manage:write';
	case Interfaces = 'status';
	// W3 status: Status > Interfaces actions, Status > Traffic Graph, state killing.
	case ControlInterfaces = 'status.interfaces:write';
	case TrafficGraph = 'status.traffic-graph';
	case CpuLoad = 'status.cpu-load';
	case KillGatewayStates = 'status.gateways:write';
	case KillStates = 'diagnostics.states:write';
	case DiagnosticStates = 'diagnostics';
	case DiagnosticRoutes = 'diagnostics.routes';
	case ArpTable = 'diagnostics.arp';
	case EditArpTable = 'diagnostics.arp:write';
	case NdpTable = 'diagnostics.ndp';
	case EditNdpTable = 'diagnostics.ndp:write';
	case SocketTable = 'diagnostics.sockets';
	case PfInfo = 'diagnostics.pfinfo';
	case PfTop = 'diagnostics.pftop';
	case StatesSummary = 'diagnostics.statessummary';
	case SourceTracking = 'diagnostics.sources';
	case RemoveSourceTracking = 'diagnostics.sources:write';
	case RunPing = 'diagnostics.ping:write';
	case RunTraceroute = 'diagnostics.traceroute:write';
	case SystemActivity = 'diagnostics.system-activity';
	case Smart = 'diagnostics.smart';
	case RunSmartTest = 'diagnostics.smart:write';
	case Tables = 'diagnostics.tables';
	case ChangeTables = 'diagnostics.tables:write';
	case RunTestPort = 'diagnostics.test-port:write';
	case ResetStates = 'diagnostics.reset-states:write';
	case DnsLookup = 'diagnostics:read';
	case FirewallLogs = 'logs';
	case LogDisplay = 'logs.settings';
	case EditLogDisplay = 'logs.settings:write';
	case LiveFirewallLogs = 'logs.live';
	case FirewallLogSummary = 'logs.summary';
	case FirewallRules = 'firewall.rules';
	case OutboundNat = 'firewall.nat';
	case EditRules = 'firewall.rules:write';
	case EasyRule = 'firewall.easyrule:write';
	case Schedules = 'firewall.schedules';
	case EditSchedules = 'firewall.schedules.edit:write';
	case RemoveSchedule = 'firewall.schedules.remove:write';
	case Shaper = 'firewall.shaper';
	case ShaperQueues = 'firewall.shaper.queues';
	case EditShaper = 'firewall.shaper:write';
	case Limiters = 'firewall.shaper.limiters';
	case EditLimiters = 'firewall.shaper.limiters:write';
	case ShaperWizard = 'firewall.shaper.wizard';
	case RunShaperWizard = 'firewall.shaper.wizard:write';
	case QueueStatus = 'firewall.shaper.status';
	case LimiterInfo = 'diagnostics.limiter-info';
	case Aliases = 'firewall.aliases';
	case EditAliases = 'firewall.aliases:write';
	case RemoveAlias = 'firewall.aliases.remove:write';
	case EditNat = 'firewall.nat:write';
	case OneToOne = 'firewall.nat.one-to-one';
	case ManageOneToOne = 'firewall.nat.one-to-one.manage:write';
	case EditOneToOne = 'firewall.nat.one-to-one.edit:write';
	case Npt = 'firewall.nat.npt';
	case ManageNpt = 'firewall.nat.npt.manage:write';
	case EditNpt = 'firewall.nat.npt.edit:write';
	case EditOutboundMapping = 'firewall.nat.outbound.edit:write';
	case PortForwards = 'firewall.nat.forwards';
	case EditPortForward = 'firewall.nat.forwards.edit:write';
	case ManagePortForwards = 'firewall.nat.forwards.manage:write';
	case WanSettings = 'interfaces.wan';
	case Assignments = 'interfaces.assignments';
	case EditAssignments = 'interfaces.assignments:write';
	case InterfaceGroups = 'interfaces.groups';
	case RemoveInterfaceGroup = 'interfaces.groups.remove:write';
	case InterfaceGroupEditor = 'interfaces.groups.edit';
	case EditInterfaceGroup = 'interfaces.groups.edit:write';
	case EditWanSettings = 'interfaces.wan:write';
	case StaticIpv6Settings = 'interfaces.ipv6';
	case EditStaticIpv6 = 'interfaces.ipv6:write';
	case NicSettings = 'interfaces.nicsettings';
	case EditNicSettings = 'interfaces.nicsettings:write';
	case UserManager = 'system.usermanager';
	case EditUserManager = 'system.usermanager:write';
	case GroupManager = 'system.groupmanager';
	case EditGroupManager = 'system.groupmanager:write';
	case UserPrivileges = 'system.usermanager-addprivs';
	case EditUserPrivileges = 'system.usermanager-addprivs:write';
	case UserManagerSettings = 'system.usermanager-settings';
	case EditUserManagerSettings = 'system.usermanager-settings:write';
	case AuthServers = 'system.authservers';
	case EditAuthServers = 'system.authservers:write';
	case OwnPasswordPage = 'system.passwordmg';
	case ChangeOwnPassword = 'system.passwordmg:write';
	case Resolver = 'services.dns';
	case EditResolver = 'services.dns:write';
	case DnsAccessLists = 'services.dns.acls';
	case EditDnsAccessLists = 'services.dns.acls:write';
	case DnsAdvanced = 'services.dns.advanced';
	case EditDnsAdvanced = 'services.dns.advanced:write';
	case DnsDomainEditor = 'services.dns.domain.edit';
	case EditDnsDomain = 'services.dns.domain.edit:write';
	case DnsHostEditor = 'services.dns.host.edit';
	case EditDnsHost = 'services.dns.host.edit:write';
	case ConfigurationHistory = 'config';
	case RestoreConfigurationHistory = 'config:write';
	case Backup = 'diagnostics.backup';
	case RunBackup = 'diagnostics.backup:write';
	case RemoteBackup = 'diagnostics.backup.remote';
	case EditRemoteBackup = 'diagnostics.backup.remote:write';
	case GatewayStatus = 'status.gateways';
	case ServiceInventory = 'status.services';
	case ControlService = 'status.services:write';
	case GatewayGroupStatus = 'status.gatewaygroups';
	case DhcpLeases = 'status.dhcp-leases';
	case DeleteDhcpLease = 'status.dhcp-leases:write';
	case EditDhcpCustom = 'services.dhcp.custom:write';
	case EditResolverCustom = 'services.dns.custom:write';
	case Dhcp = 'services.dhcp';
	case EditDhcp = 'services.dhcp:write';
	case DhcpMappingEditor = 'services.dhcp.mappings';
	case EditDhcpMapping = 'services.dhcp.mappings:write';
	case DhcpRegistration = 'services.dhcp.settings';
	case EditDhcpRegistration = 'services.dhcp.settings:write';
	case Dhcp6 = 'services.dhcpv6';
	case EditDhcp6 = 'services.dhcpv6:write';
	case Dhcp6MappingEditor = 'services.dhcpv6.mappings';
	case EditDhcp6Mapping = 'services.dhcpv6.mappings:write';
	case Dhcp6Settings = 'services.dhcpv6.settings';
	case EditDhcp6Settings = 'services.dhcpv6.settings:write';
	case Dhcp6Leases = 'status.dhcpv6-leases';
	case DeleteDhcp6Lease = 'status.dhcpv6-leases:write';
	case DhcpRelay = 'services.dhcp-relay';
	case EditDhcpRelay = 'services.dhcp-relay:write';
	case Dhcp6Relay = 'services.dhcpv6-relay';
	case EditDhcp6Relay = 'services.dhcpv6-relay:write';
	case RouterAdvertisement = 'services.ra';
	case EditRouterAdvertisement = 'services.ra:write';
	case ApplyRouterAdvertisement = 'services.ra.apply:write';
	case OpenVpnServers = 'vpn.openvpn.servers';
	case EditOpenVpnServers = 'vpn.openvpn.servers:write';
	case OpenVpnServerAdvanced = 'vpn.openvpn.servers.advanced:write';
	case OpenVpnClients = 'vpn.openvpn.clients';
	case EditOpenVpnClients = 'vpn.openvpn.clients:write';
	case OpenVpnClientAdvanced = 'vpn.openvpn.clients.advanced:write';
	case OpenVpnOverrides = 'vpn.openvpn.csc';
	case EditOpenVpnOverrides = 'vpn.openvpn.csc:write';
	case OpenVpnOverrideAdvanced = 'vpn.openvpn.csc.advanced:write';
	case OpenVpnWizard = 'vpn.openvpn.wizard';
	case EditOpenVpnWizard = 'vpn.openvpn.wizard:write';
	case OpenVpnStatus = 'status.openvpn';
	case KillOpenVpnClient = 'status.openvpn:write';
	case Ntp = 'services.ntpd';
	case EditNtp = 'services.ntpd:write';
	case NtpAcls = 'services.ntpd.acls';
	case EditNtpAcls = 'services.ntpd.acls:write';
	case NtpGps = 'services.ntpd.gps';
	case EditNtpGps = 'services.ntpd.gps:write';
	case NtpPps = 'services.ntpd.pps';
	case EditNtpPps = 'services.ntpd.pps:write';
	case NtpStatus = 'status.ntp';
	// Services > Dynamic DNS (clients, RFC 2136, Check IP), DNS Forwarder and Wake-on-LAN: the list grant and the 1.2 editor grants.
	case DynamicDns = 'services.dyndns';
	case ManageDynamicDns = 'services.dyndns:write';
	case EditDynamicDns = 'services.dyndns.edit:write';
	case Rfc2136 = 'services.rfc2136';
	case ManageRfc2136 = 'services.rfc2136:write';
	case EditRfc2136 = 'services.rfc2136.edit:write';
	case CheckIp = 'services.checkip';
	case ManageCheckIp = 'services.checkip:write';
	case EditCheckIp = 'services.checkip.edit:write';
	case DnsForwarder = 'services.dnsforwarder';
	case EditDnsForwarder = 'services.dnsforwarder:write';
	case EditForwarderHost = 'services.dnsforwarder.host:write';
	case EditForwarderDomain = 'services.dnsforwarder.domain:write';
	case EditForwarderCustom = 'services.dnsforwarder.custom:write';
	case WakeOnLan = 'services.wol';
	case ManageWakeOnLan = 'services.wol:write';
	case EditWakeOnLan = 'services.wol.edit:write';
	// Services > IGMP Proxy, SNMP and UPnP IGD & PCP, Status > UPnP IGD & PCP and Diagnostics > Packet Capture.
	case IgmpProxy = 'services.igmpproxy';
	case EditIgmpProxy = 'services.igmpproxy:write';
	case IgmpProxyEntry = 'services.igmpproxy.edit';
	case EditIgmpProxyEntry = 'services.igmpproxy.edit:write';
	case Snmp = 'services.snmp';
	case EditSnmp = 'services.snmp:write';
	case Upnp = 'services.upnp';
	case EditUpnp = 'services.upnp:write';
	case UpnpStatus = 'status.upnp';
	case DeleteUpnpMappings = 'status.upnp:write';
	// W2 actions: Diagnostics > Reboot, Halt System, Factory Defaults and Status > Filter Reload.
	case RebootPage = 'diagnostics.reboot';
	case RunReboot = 'diagnostics.reboot:write';
	case HaltPage = 'diagnostics.halt';
	case RunHalt = 'diagnostics.halt:write';
	case FactoryDefaultsPage = 'diagnostics.factory-defaults';
	case RunFactoryDefaults = 'diagnostics.factory-defaults:write';
	case FilterReloadPage = 'status.filter-reload';
	case RunFilterReload = 'status.filter-reload:write';
	case PacketCapture = 'diagnostics.packet-capture';
	case RunPacketCapture = 'diagnostics.packet-capture:write';
	case ResolverStatus = 'status.dns-resolver';
	// D4 PPP (agent ppp): Interfaces > PPPs, Services > PPPoE Server, VPN > L2TP, Status > System Logs > PPPoE/L2TP Server.
	case Ppps = 'interfaces.ppps';
	case ManagePpps = 'interfaces.ppps:write';
	case PppEditor = 'interfaces.ppps.edit';
	case EditPpp = 'interfaces.ppps.edit:write';
	case PppoeServer = 'services.pppoe';
	case ManagePppoeServers = 'services.pppoe:write';
	case PppoeServerEditor = 'services.pppoe.edit';
	case EditPppoeServer = 'services.pppoe.edit:write';
	case L2tp = 'vpn.l2tp';
	case EditL2tp = 'vpn.l2tp:write';
	case L2tpUsers = 'vpn.l2tp.users';
	case L2tpUserEditor = 'vpn.l2tp.users.edit';
	case EditL2tpUser = 'vpn.l2tp.users.edit:write';
	case PppLogs = 'status.logs.vpn';
	case ResolverLog = 'status.logs.resolver';
	case SystemLogs = 'status.logs.system';
	case PackageLogs = 'status.logs.packages';
	case Laggs = 'interfaces.laggs';
	case ManageLaggs = 'interfaces.laggs:write';
	case LaggEditor = 'interfaces.laggs.edit';
	case EditLagg = 'interfaces.laggs.edit:write';
	case Bridges = 'interfaces.bridges';
	case ManageBridges = 'interfaces.bridges:write';
	case BridgeEditor = 'interfaces.bridges.edit';
	case EditBridge = 'interfaces.bridges.edit:write';
	case Gifs = 'interfaces.gifs';
	case ManageGifs = 'interfaces.gifs:write';
	case GifEditor = 'interfaces.gifs.edit';
	case EditGif = 'interfaces.gifs.edit:write';
	case Gres = 'interfaces.gres';
	case ManageGres = 'interfaces.gres:write';
	case GreEditor = 'interfaces.gres.edit';
	case EditGre = 'interfaces.gres.edit:write';
	case Vxlans = 'interfaces.vxlans';
	case ManageVxlans = 'interfaces.vxlans:write';
	case VxlanEditor = 'interfaces.vxlans.edit';
	case EditVxlan = 'interfaces.vxlans.edit:write';
	// Status > CARP.
	case CarpStatus = 'status.carp';
	case ControlCarp = 'status.carp:write';
	// Interfaces > VLANs and QinQs.
	case Vlans = 'interfaces.vlans';
	case ManageVlans = 'interfaces.vlans:write';
	case VlanEditor = 'interfaces.vlans.edit';
	case EditVlan = 'interfaces.vlans.edit:write';
	case Qinqs = 'interfaces.qinqs';
	case ManageQinqs = 'interfaces.qinqs:write';
	case QinqEditor = 'interfaces.qinqs.edit';
	case EditQinq = 'interfaces.qinqs.edit:write';
	// Interfaces > Wireless (clones) and Status > Wireless.
	case Wireless = 'interfaces.wireless';
	case ManageWireless = 'interfaces.wireless:write';
	case WirelessEditor = 'interfaces.wireless.edit';
	case EditWireless = 'interfaces.wireless.edit:write';
	case WirelessStatus = 'status.wireless';
	case RescanWireless = 'status.wireless:write';
	// D6 IPsec (agent ipsec): VPN > IPsec (Tunnels, phase editors, Mobile Clients, Pre-Shared Keys, Advanced Settings), Status > IPsec.
	case Ipsec = 'vpn.ipsec';
	case EditIpsec = 'vpn.ipsec:write';
	case IpsecPhase1 = 'vpn.ipsec.phase1';
	case EditIpsecPhase1 = 'vpn.ipsec.phase1:write';
	case IpsecPhase2 = 'vpn.ipsec.phase2';
	case EditIpsecPhase2 = 'vpn.ipsec.phase2:write';
	case IpsecMobile = 'vpn.ipsec.mobile';
	case EditIpsecMobile = 'vpn.ipsec.mobile:write';
	case IpsecKeys = 'vpn.ipsec.keys';
	case RemoveIpsecKey = 'vpn.ipsec.keys:write';
	case IpsecKeyEditor = 'vpn.ipsec.keys.edit';
	case EditIpsecKey = 'vpn.ipsec.keys.edit:write';
	case IpsecSettings = 'vpn.ipsec.settings';
	case EditIpsecSettings = 'vpn.ipsec.settings:write';
	case IpsecStatus = 'status.ipsec';
	case ControlIpsec = 'status.ipsec:write';
	case IpsecLeases = 'status.ipsec.leases';
	case IpsecSad = 'status.ipsec.sad';
	// Captive Portal: Services > Captive Portal and Status > Captive Portal.
	case CaptivePortalZones = 'services.captiveportal.zones';
	case ManageCaptivePortalZones = 'services.captiveportal.zones:write';
	case CaptivePortalZoneEditor = 'services.captiveportal.zones.edit';
	case EditCaptivePortalZone = 'services.captiveportal.zones.edit:write';
	case CaptivePortal = 'services.captiveportal';
	case EditCaptivePortal = 'services.captiveportal:write';
	case CaptivePortalMacs = 'services.captiveportal.macs';
	case EditCaptivePortalMacs = 'services.captiveportal.macs:write';
	case CaptivePortalAllowedIps = 'services.captiveportal.allowedips';
	case EditCaptivePortalAllowedIps = 'services.captiveportal.allowedips:write';
	case CaptivePortalAllowedHostnames = 'services.captiveportal.allowedhostnames';
	case EditCaptivePortalAllowedHostnames = 'services.captiveportal.allowedhostnames:write';
	case CaptivePortalVouchers = 'services.captiveportal.vouchers';
	case EditCaptivePortalVouchers = 'services.captiveportal.vouchers:write';
	case EditCaptivePortalRoll = 'services.captiveportal.vouchers.roll:write';
	case CaptivePortalHa = 'services.captiveportal.hasync';
	case EditCaptivePortalHa = 'services.captiveportal.hasync:write';
	case CaptivePortalFiles = 'services.captiveportal.files';
	case EditCaptivePortalFiles = 'services.captiveportal.files:write';
	case CaptivePortalStatus = 'status.captiveportal';
	case DisconnectCaptivePortal = 'status.captiveportal:write';
	case CaptivePortalVoucherStatus = 'status.captiveportal.vouchers';
	case CaptivePortalRollStatus = 'status.captiveportal.rolls';
	case CaptivePortalVoucherTest = 'status.captiveportal.test';
	case TestCaptivePortalVouchers = 'status.captiveportal.test:write';
	case CaptivePortalVoucherExpiry = 'status.captiveportal.expire';
	case ExpireCaptivePortalVouchers = 'status.captiveportal.expire:write';
	case DeleteIpsecSa = 'status.ipsec.sad:write';
	case IpsecSpd = 'status.ipsec.spd';

	private const array DASHBOARD_GRANTS = ['page-system-login-logout','page-dashboard-all','page-all'];

	public function permits(array $grants, array $scopes, bool $readonly = false): bool {
		// Personal preferences belong to the authenticated owner independently of the token's data scopes.
		if ($this === self::LogDisplay || $this === self::EditLogDisplay) {
			// The pinned log API grants access to events. Settings have their own page grant.
			return in_array('page-diagnostics-logs-settings',$grants,true)
				&& self::permitsArea($grants,$scopes,'logs','page-diagnostics-logs-settings',$this === self::EditLogDisplay,$readonly);
		}
		// The personal key pages are the "REST API access" privilege itself; a browser session without it has none of them.
		$keyAccess = in_array('page-system-restapi-keys',$grants,true);
		if ($this === self::OwnApiKeys) return $keyAccess;
		if ($this === self::CreateOwnApiKey) {
			return in_array('page-system-restapi-keys',$grants,true) && !$readonly && !in_array('user-config-readonly',$grants,true)
				&& ($scopes === [] || in_array('users:write',$scopes,true));
		}
		if (in_array($this,[self::AllApiKeys,self::RevokeApiKey,self::CreateAdminApiKey],true)) {
			// The System REST API page has a distinct root-warning grant. An area privilege alone cannot substitute for it.
			$write = $this !== self::AllApiKeys;
			return in_array('page-system-restapi',$grants,true)
				&& (!$write || (!$readonly && !in_array('user-config-readonly',$grants,true)))
				&& ($scopes === [] || in_array('users:write',$scopes,true) || (!$write && in_array('users:read',$scopes,true)));
		}
		// Every account may have its own second factor; ApiIdentity::allows keeps it to browser sessions, never keys.
		if ($this === self::OwnTwoFactor) return true;
		if (in_array($this,[self::EditOwnDashboard,self::EditOwnAppearance,self::EditOwnProfile,self::RevokeOwnApiKeys],true)) {
			$own = match ($this) {
				self::RevokeOwnApiKeys => $keyAccess,
				self::EditOwnDashboard => $keyAccess || array_intersect(self::DASHBOARD_GRANTS, $grants) !== [],
				// The profile is written to the user's entry in the configuration; appearance is a private preference file.
				self::EditOwnProfile => $keyAccess || array_intersect(['page-system-usermanager-passwordmg','page-all'], $grants) !== [],
				default => true,
			};
			return $own && !$readonly && !in_array('user-config-readonly', $grants, true);
		}
		if ($this === self::Dashboard) return array_intersect(self::DASHBOARD_GRANTS, $grants) !== [];
		$pageGrant = match ($this) {
			self::SystemStatus => self::DASHBOARD_GRANTS,
			self::Notices => ['user-view-notices','user-view-clear-notices'],
			self::EditNotices => 'user-view-clear-notices',
			self::AdvancedFirewall, self::EditAdvancedFirewall => 'page-system-advanced-firewall',
			self::AdvancedNetwork, self::EditAdvancedNetwork => 'page-system-advanced-network',
			self::SystemTunables, self::EditSystemTunables => 'page-system-advanced-sysctl',
			self::AdvancedPerformance, self::EditAdvancedPerformance => 'page-system-advanced-performance',
			self::AdminAccess, self::EditAdminAccess => 'page-system-advanced-admin',
			self::RestApiSettings, self::EditRestApiSettings => 'page-system-restapi',
			self::RestApiStatus => 'page-status-restapi',
			// The pinned explorer and guide open with REST API access, with the settings page or with their own privilege.
			self::RestApiExplorer => ['page-system-restapi-keys', 'page-system-restapi', 'page-system-restapi-explorer'],
			self::AdvancedNotifications, self::EditAdvancedNotifications => 'page-system-advanced-notifications',
			self::SystemUpdate, self::EditSystemUpdate => 'page-system-update',
			self::UpdateSettings, self::EditUpdateSettings => 'page-system-update-settings',
			self::BootEnvironments, self::EditBootEnvironments => 'page-system-boot-environments',
			self::HaSync, self::EditHaSync => 'page-system-hasync',
			// Every setting the guide asks for: an administrator with all pages only, as the commands check again.
			self::SetupGuide, self::EditSetupGuide => 'page-all',
			self::ApplyHaSync => 'system-xmlrpc-ha-sync',
			self::PackagesInstalled => 'page-system-packagemanager-installed',
			self::PackagesAvailable => 'page-system-packagemanager',
			self::PackageRepositories, self::EditPackageRepositories => 'page-system-packagemanager-repositories',
			self::PackageInstall, self::EditPackageInstall => 'page-system-packagemanager-installpackage',
			self::CertificateAuthorities, self::EditCertificateAuthorities => 'page-system-camanager',
			self::Certificates, self::EditCertificates => 'page-system-certmanager',
			self::Revocation, self::EditRevocation => 'page-system-crlmanager',
			self::CertificateRenewal, self::CertificateRenewalReview, self::EditCertificateRenewal => 'page-system-certmanager-renew',
			self::CrashReporter, self::EditCrashReporter => 'page-diagnostics-crash-reporter',
			self::GeneralSetup, self::EditGeneralSetup => 'page-system-generalsetup',
			self::AdvancedMisc, self::EditAdvancedMisc => 'page-system-advanced-misc',
			self::Gateways, self::ManageGateways => 'page-system-gateways',
			self::GatewayGroups, self::ManageGatewayGroups => 'page-system-gatewaygroups',
			self::GatewayGroupEditor, self::WriteGatewayGroup => 'page-system-gateways-editgatewaygroups',
			self::GatewayEditor, self::WriteGateway => 'page-system-gateways-editgateway',
			self::StaticRoutes, self::ManageStaticRoutes => 'page-system-staticroutes',
			self::StaticRouteEditor, self::WriteStaticRoute => 'page-system-staticroutes-editroute',
			self::VirtualIps, self::ManageVirtualIps => 'page-firewall-virtualipaddresses',
			self::VirtualIpEditor, self::EditVirtualIp => 'page-firewall-virtualipaddress-edit',
			self::Interfaces, self::ControlInterfaces => 'page-status-interfaces',
			self::TrafficGraph => 'page-status-trafficgraph',
			self::CpuLoad => 'page-status-cpuload',
			self::KillStates => 'page-diagnostics-showstates',
			self::DiagnosticStates => 'page-diagnostics-showstates',
			self::DiagnosticRoutes => 'page-diagnostics-routingtables',
			self::ArpTable, self::EditArpTable => 'page-diagnostics-arptable',
			self::NdpTable, self::EditNdpTable => 'page-diagnostics-ndptable',
			self::SocketTable => 'page-diagnostics-sockets',
			self::PfInfo => 'page-diagnostics-pf-info',
			self::PfTop => 'page-diagnostics-system-pftop',
			self::StatesSummary => 'page-diagnostics-statessummary',
			self::SourceTracking, self::RemoveSourceTracking => 'page-diagnostics-sourcetracking',
			self::RunPing => 'page-diagnostics-ping',
			self::RunTraceroute => 'page-diagnostics-traceroute',
			self::SystemActivity => 'page-diagnostics-system-activity',
			self::Smart, self::RunSmartTest => 'page-diagnostics-smart',
			self::Tables, self::ChangeTables => 'page-diagnostics-tables',
			self::RunTestPort => 'page-diagnostics-testport',
			self::ResetStates => 'page-diagnostics-resetstate',
			self::DnsLookup => 'page-diagnostics-dns',
			self::LiveFirewallLogs => 'page-diagnostics-logs-firewall-dynamic',
			self::FirewallLogSummary => 'page-diagnostics-logs-firewall-summary',
			self::FirewallLogs => 'page-diagnostics-logs-firewall',
			self::FirewallRules => 'page-firewall-rules',
			self::EditRules => 'page-firewall-rules-edit',
			self::EasyRule => 'page-firewall-easyrule',
			self::Schedules, self::RemoveSchedule => 'page-firewall-schedules',
			self::EditSchedules => 'page-firewall-schedules-edit',
			self::Shaper, self::EditShaper => 'page-firewall-trafficshaper',
			self::ShaperQueues => 'page-firewall-trafficshaper-queues',
			self::Limiters, self::EditLimiters => 'page-firewall-trafficshaper-limiter',
			self::ShaperWizard, self::RunShaperWizard => 'page-firewall-trafficshaper-wizard',
			self::QueueStatus => 'page-status-trafficshaper-queues',
			self::LimiterInfo => 'page-diagnostics-limiter-info',
			self::Aliases, self::RemoveAlias => 'page-firewall-aliases',
			self::EditAliases => 'page-firewall-alias-edit',
			self::OutboundNat, self::EditNat => 'page-firewall-nat-outbound',
			self::OneToOne, self::ManageOneToOne => 'page-firewall-nat-1-1',
			self::EditOneToOne => 'page-firewall-nat-1-1-edit',
			self::Npt, self::ManageNpt => 'page-firewall-nat-npt',
			self::EditNpt => 'page-firewall-nat-npt-edit',
			self::EditOutboundMapping => 'page-firewall-nat-outbound-edit',
			self::PortForwards, self::ManagePortForwards => 'page-firewall-nat-portforward',
			self::EditPortForward => 'page-firewall-nat-portforward-edit',
			self::WanSettings, self::EditWanSettings, self::StaticIpv6Settings, self::EditStaticIpv6 => 'page-interfaces',
			self::NicSettings, self::EditNicSettings => 'page-interfaces-nicsettings',
			self::UserManager, self::EditUserManager => 'page-system-usermanager',
			self::GroupManager, self::EditGroupManager => 'page-system-groupmanager',
			self::UserPrivileges, self::EditUserPrivileges => 'page-system-usermanager-addprivs',
			self::UserManagerSettings, self::EditUserManagerSettings => 'page-system-usermanager-settings',
			self::AuthServers, self::EditAuthServers => 'page-system-authservers',
			self::OwnPasswordPage, self::ChangeOwnPassword => 'page-system-usermanager-passwordmg',
			self::Assignments, self::EditAssignments => 'page-interfaces-assignnetworkports',
			self::InterfaceGroups, self::RemoveInterfaceGroup => 'page-interfaces-groups',
			self::InterfaceGroupEditor, self::EditInterfaceGroup => 'page-interfaces-groups-edit',
			self::Resolver, self::EditResolver => 'page-services-dnsresolver',
			self::DnsAccessLists, self::EditDnsAccessLists => 'page-services-dnsresolver-acls',
			self::DnsAdvanced, self::EditDnsAdvanced => 'page-services-dnsresolver-advanced',
			self::DnsDomainEditor, self::EditDnsDomain => 'page-services-dnsresolver-editdomainoverride',
			self::DnsHostEditor, self::EditDnsHost => 'page-services-dnsresolver-edithost',
			self::ConfigurationHistory, self::RestoreConfigurationHistory => 'page-diagnostics-configurationhistory',
			self::Backup, self::RunBackup => 'page-diagnostics-backup-restore',
			self::RemoteBackup, self::EditRemoteBackup => 'page-diagnostics-backup-restore-remote',
			self::GatewayStatus, self::KillGatewayStates => 'page-status-gateways',
			self::ServiceInventory, self::ControlService => 'page-status-services',
			self::GatewayGroupStatus => 'page-status-gatewaygroups',
			self::DhcpLeases, self::DeleteDhcpLease => 'page-status-dhcpleases',
			// Root-equivalent free-form daemon configuration has its own privileges, as in 1.2.
			self::EditDhcpCustom => 'page-services-dhcpserver-kea-custom',
			self::EditResolverCustom => 'page-services-dnsresolver-custom',
			self::Dhcp, self::EditDhcp => 'page-services-dhcpserver',
			self::DhcpMappingEditor, self::EditDhcpMapping => 'page-services-dhcpserver-editstaticmapping',
			self::DhcpRegistration, self::EditDhcpRegistration => 'page-services-dhcpserver-settings',
			self::Dhcp6, self::EditDhcp6 => 'page-services-dhcpv6server',
			self::Dhcp6MappingEditor, self::EditDhcp6Mapping => 'page-services-dhcpserverv6-editstaticmapping',
			self::Dhcp6Settings, self::EditDhcp6Settings => 'page-services-dhcpv6server-settings',
			self::Dhcp6Leases, self::DeleteDhcp6Lease => 'page-status-dhcpv6leases',
			self::DhcpRelay, self::EditDhcpRelay => 'page-services-dhcprelay',
			self::Dhcp6Relay, self::EditDhcp6Relay => 'page-services-dhcpv6relay',
			self::RouterAdvertisement, self::EditRouterAdvertisement, self::ApplyRouterAdvertisement => 'page-services-router-advertisement',
			self::OpenVpnServers, self::EditOpenVpnServers => 'page-openvpn-server',
			self::OpenVpnServerAdvanced => 'page-openvpn-server-advanced',
			self::OpenVpnClients, self::EditOpenVpnClients => 'page-openvpn-client',
			self::OpenVpnClientAdvanced => 'page-openvpn-client-advanced',
			self::OpenVpnOverrides, self::EditOpenVpnOverrides => 'page-openvpn-csc',
			self::OpenVpnOverrideAdvanced => 'page-openvpn-csc-advanced',
			self::OpenVpnWizard, self::EditOpenVpnWizard => 'page-openvpn-wizard',
			self::OpenVpnStatus, self::KillOpenVpnClient => 'page-status-openvpn',
			self::Ntp, self::EditNtp => 'page-services-ntpd',
			self::NtpAcls, self::EditNtpAcls => 'page-services-ntpd-acls',
			self::NtpGps, self::EditNtpGps => 'page-services-ntpd-gps',
			self::NtpPps, self::EditNtpPps => 'page-services-ntpd-pps',
			self::NtpStatus => 'page-status-ntp',
			self::DynamicDns, self::ManageDynamicDns => 'page-services-dynamicdnsclients',
			self::EditDynamicDns => 'page-services-dynamicdnsclient',
			self::Rfc2136, self::ManageRfc2136 => 'page-services-rfc2136clients',
			self::EditRfc2136 => 'page-services-rfc2136edit',
			self::CheckIp, self::ManageCheckIp => 'page-services-checkipservices',
			self::EditCheckIp => 'page-services-checkipedit',
			self::DnsForwarder, self::EditDnsForwarder => 'page-services-dnsforwarder',
			self::EditForwarderHost => 'page-services-dnsforwarder-edithost',
			self::EditForwarderDomain => 'page-services-dnsforwarder-editdomainoverride',
			self::EditForwarderCustom => 'page-services-dnsforwarder-custom',
			self::WakeOnLan, self::ManageWakeOnLan => 'page-services-wakeonlan',
			self::EditWakeOnLan => 'page-services-wakeonlan-edit',
			self::IgmpProxy, self::EditIgmpProxy => 'page-services-igmpproxy',
			self::IgmpProxyEntry, self::EditIgmpProxyEntry => 'page-services-igmpproxy-edit',
			self::Snmp, self::EditSnmp => 'page-services-snmp',
			// The pinned settings page is the package form pkg_edit.php, so its privilege opens it too.
			self::Upnp, self::EditUpnp => ['page-services-upnp', 'page-package-edit'],
			self::UpnpStatus, self::DeleteUpnpMappings => 'page-status-upnpstatus',
			self::PacketCapture, self::RunPacketCapture => 'page-diagnostics-packetcapture',
			self::RebootPage, self::RunReboot => 'page-diagnostics-rebootsystem',
			self::HaltPage, self::RunHalt => 'page-diagnostics-haltsystem',
			self::FactoryDefaultsPage, self::RunFactoryDefaults => 'page-diagnostics-factorydefaults',
			self::FilterReloadPage, self::RunFilterReload => 'page-status-filterreloadstatus',
			self::ResolverStatus => 'page-status-dns-resolver',
			self::Ppps, self::ManagePpps => 'page-interfaces-ppps',
			self::PppEditor, self::EditPpp => 'page-interfaces-ppps-edit',
			self::PppoeServer, self::ManagePppoeServers => 'page-services-pppoeserver',
			self::PppoeServerEditor, self::EditPppoeServer => 'page-services-pppoeserver-edit',
			self::L2tp, self::EditL2tp => 'page-vpn-vpnl2tp',
			self::L2tpUsers => 'page-vpn-vpnl2tp-users',
			self::L2tpUserEditor, self::EditL2tpUser => 'page-vpn-vpnl2tp-users-edit',
			self::PppLogs => 'page-diagnostics-logs-pptpvpn',
			self::CaptivePortalZones, self::ManageCaptivePortalZones => 'page-services-captiveportal-zones',
			self::CaptivePortalZoneEditor, self::EditCaptivePortalZone => 'page-services-captiveportal-editzones',
			self::CaptivePortal, self::EditCaptivePortal => 'page-services-captiveportal',
			self::CaptivePortalMacs => ['page-services-captiveportal-macaddresses', 'page-services-captiveportal-editmacaddresses'],
			self::EditCaptivePortalMacs => 'page-services-captiveportal-editmacaddresses',
			self::CaptivePortalAllowedIps => ['page-services-captiveportal-allowedips', 'page-services-captiveportal-editallowedips'],
			self::EditCaptivePortalAllowedIps => 'page-services-captiveportal-editallowedips',
			self::CaptivePortalAllowedHostnames => ['page-services-captiveportal-allowedhostnames', 'page-services-captiveportal-editallowedhostnames'],
			self::EditCaptivePortalAllowedHostnames => 'page-services-captiveportal-editallowedhostnames',
			self::CaptivePortalVouchers, self::EditCaptivePortalVouchers => 'page-services-captiveportal-vouchers',
			self::EditCaptivePortalRoll => 'page-services-captiveportal-voucher-edit',
			self::CaptivePortalHa, self::EditCaptivePortalHa => 'page-services-captiveportal-hasync',
			self::CaptivePortalFiles, self::EditCaptivePortalFiles => 'page-services-captiveportal-filemanager',
			self::CaptivePortalStatus, self::DisconnectCaptivePortal => 'page-status-captiveportal',
			self::CaptivePortalVoucherStatus => 'page-status-captiveportal-vouchers',
			self::CaptivePortalRollStatus => 'page-status-captiveportal-voucher-rolls',
			self::CaptivePortalVoucherTest, self::TestCaptivePortalVouchers => 'page-status-captiveportal-test',
			self::CaptivePortalVoucherExpiry, self::ExpireCaptivePortalVouchers => 'page-status-captiveportal-expire',
			self::ResolverLog => 'page-diagnostics-logs-resolver',
			self::SystemLogs => 'page-diagnostics-logs-system',
			self::PackageLogs => 'page-status-packagelogs',
			self::CarpStatus, self::ControlCarp => 'page-status-carp',
			self::Vxlans, self::ManageVxlans => 'page-interfaces-vxlan',
			self::VxlanEditor, self::EditVxlan => 'page-interfaces-vxlan-edit',
			self::Gres, self::ManageGres => 'page-interfaces-gre',
			self::GreEditor, self::EditGre => 'page-interfaces-gre-edit',
			self::Gifs, self::ManageGifs => 'page-interfaces-gif',
			self::GifEditor, self::EditGif => 'page-interfaces-gif-edit',
			self::Bridges, self::ManageBridges => 'page-interfaces-bridge',
			self::BridgeEditor, self::EditBridge => 'page-interfaces-bridge-edit',
			self::Laggs, self::ManageLaggs => 'page-interfaces-lagg',
			self::LaggEditor, self::EditLagg => 'page-interfaces-lagg-edit',
			self::Vlans, self::ManageVlans => 'page-interfaces-vlan',
			self::VlanEditor, self::EditVlan => 'page-interfaces-vlan-edit',
			self::Qinqs, self::ManageQinqs => 'page-interfaces-qinq',
			self::QinqEditor, self::EditQinq => 'page-interfaces-qinq-edit',
			self::Wireless, self::ManageWireless => 'page-interfaces-wireless',
			self::WirelessEditor, self::EditWireless => 'page-interfaces-wireless-edit',
			self::WirelessStatus, self::RescanWireless => 'page-diagnostics-wirelessstatus',
			self::Ipsec, self::EditIpsec => 'page-vpn-ipsec',
			self::IpsecPhase1, self::EditIpsecPhase1 => 'page-vpn-ipsec-editphase1',
			self::IpsecPhase2, self::EditIpsecPhase2 => 'page-vpn-ipsec-editphase2',
			self::IpsecMobile, self::EditIpsecMobile => 'page-vpn-ipsec-mobile',
			self::IpsecKeys, self::RemoveIpsecKey => 'page-vpn-ipsec-listkeys',
			self::IpsecKeyEditor, self::EditIpsecKey => 'page-vpn-ipsec-editkeys',
			self::IpsecSettings, self::EditIpsecSettings => 'page-vpn-ipsec-settings',
			self::IpsecStatus, self::ControlIpsec => 'page-status-ipsec',
			self::IpsecLeases => 'page-status-ipsec-leases',
			self::IpsecSad, self::DeleteIpsecSa => 'page-status-ipsec-sad',
			self::IpsecSpd => 'page-status-ipsec-spd',
		};
		return self::permitsArea($grants, $scopes, $this->scopeArea(), $pageGrant, str_ends_with($this->value, ':write'), $readonly)
			|| ($this === self::RouterAdvertisement && self::ApplyRouterAdvertisement->permits($grants, $scopes, $readonly));
	}

	/** The credential scope area checked alongside this operation's owner grant. */
	public function scopeArea(): string {
		return match ($this) {
			self::AllApiKeys, self::RevokeApiKey, self::CreateOwnApiKey, self::CreateAdminApiKey => 'users',
			self::GatewayStatus, self::GatewayGroupStatus, self::DhcpLeases, self::DeleteDhcpLease, self::ControlInterfaces, self::TrafficGraph, self::CpuLoad,
				self::KillGatewayStates => self::Interfaces->value,
			self::KillStates => self::DiagnosticStates->value,
			self::ControlService => self::ServiceInventory->value,
			self::AdvancedFirewall, self::EditAdvancedFirewall, self::AdvancedNetwork, self::EditAdvancedNetwork, self::SystemTunables,
				self::EditSystemTunables, self::AdvancedPerformance, self::EditAdvancedPerformance => self::AdminAccess->value,
			self::GeneralSetup, self::EditGeneralSetup, self::SetupGuide, self::EditSetupGuide => self::AdminAccess->value,
			self::AdvancedMisc, self::EditAdvancedMisc => self::AdminAccess->value,
			self::RestApiSettings, self::EditRestApiSettings, self::RestApiStatus, self::RestApiExplorer => self::AdminAccess->value,
			self::AdvancedNotifications, self::EditAdvancedNotifications => self::AdminAccess->value,
			self::SystemUpdate, self::EditSystemUpdate, self::UpdateSettings, self::EditUpdateSettings => self::AdminAccess->value,
			self::BootEnvironments, self::EditBootEnvironments => self::AdminAccess->value,
			self::ApplyHaSync => self::HaSync->value,
			self::PackagesInstalled, self::PackagesAvailable, self::PackageRepositories, self::EditPackageRepositories, self::PackageInstall,
				self::EditPackageInstall => self::AdminAccess->value,
			self::Notices, self::EditNotices => self::SystemStatus->value,
			self::CrashReporter, self::EditCrashReporter => self::DiagnosticStates->value,
			self::IgmpProxyEntry, self::EditIgmpProxyEntry => self::IgmpProxy->value,
			self::UpnpStatus, self::DeleteUpnpMappings => self::Upnp->value,
			self::DnsAccessLists, self::EditDnsAccessLists => self::Resolver->value,
			self::NtpAcls, self::EditNtpAcls, self::NtpGps, self::EditNtpGps, self::NtpPps, self::EditNtpPps => self::Ntp->value,
			self::ResolverStatus => self::Resolver->value,
			// The pinned REST scope areas of these services.
			self::DynamicDns, self::ManageDynamicDns, self::EditDynamicDns, self::Rfc2136, self::ManageRfc2136, self::EditRfc2136,
			self::CheckIp, self::ManageCheckIp, self::EditCheckIp => 'services.ddns',
			self::DnsForwarder, self::EditDnsForwarder, self::EditForwarderHost, self::EditForwarderDomain, self::EditForwarderCustom => self::Resolver->value,
			self::WakeOnLan, self::ManageWakeOnLan, self::EditWakeOnLan => 'services.misc',
			self::LiveFirewallLogs, self::FirewallLogSummary, self::LogDisplay, self::EditLogDisplay, self::SystemLogs, self::PackageLogs => self::FirewallLogs->value,
			self::DnsHostEditor, self::EditDnsHost, self::DnsAdvanced, self::EditDnsAdvanced, self::DnsDomainEditor, self::EditDnsDomain => self::Resolver->value,
			self::GatewayGroups, self::ManageGatewayGroups, self::GatewayGroupEditor, self::WriteGatewayGroup,
			self::Gateways, self::ManageGateways, self::GatewayEditor, self::WriteGateway,
			self::StaticRoutes, self::ManageStaticRoutes, self::StaticRouteEditor, self::WriteStaticRoute => 'routing',
			self::VirtualIpEditor, self::EditVirtualIp, self::ManageVirtualIps => self::VirtualIps->value,
			self::PppEditor, self::EditPpp, self::ManagePpps => self::Ppps->value,
			self::VlanEditor, self::EditVlan, self::ManageVlans => self::Vlans->value,
			self::VxlanEditor, self::EditVxlan, self::ManageVxlans => self::Vxlans->value,
			self::GreEditor, self::EditGre, self::ManageGres => self::Gres->value,
			self::GifEditor, self::EditGif, self::ManageGifs => self::Gifs->value,
			self::BridgeEditor, self::EditBridge, self::ManageBridges => self::Bridges->value,
			self::LaggEditor, self::EditLagg, self::ManageLaggs => self::Laggs->value,
			self::QinqEditor, self::EditQinq, self::ManageQinqs => self::Qinqs->value,
			self::WirelessEditor, self::EditWireless, self::ManageWireless => self::Wireless->value,
			self::PppoeServerEditor, self::EditPppoeServer, self::ManagePppoeServers => self::PppoeServer->value,
			self::EditL2tp, self::L2tpUsers, self::L2tpUserEditor, self::EditL2tpUser => self::L2tp->value,
			self::CaptivePortalZones, self::ManageCaptivePortalZones, self::CaptivePortalZoneEditor, self::EditCaptivePortalZone,
				self::CaptivePortalMacs, self::EditCaptivePortalMacs, self::CaptivePortalAllowedIps, self::EditCaptivePortalAllowedIps,
				self::CaptivePortalAllowedHostnames, self::EditCaptivePortalAllowedHostnames, self::CaptivePortalVouchers, self::EditCaptivePortalVouchers,
				self::EditCaptivePortalRoll, self::CaptivePortalHa, self::EditCaptivePortalHa, self::CaptivePortalFiles, self::EditCaptivePortalFiles
				=> self::CaptivePortal->value,
			self::CaptivePortalVoucherStatus, self::CaptivePortalRollStatus, self::CaptivePortalVoucherTest, self::TestCaptivePortalVouchers,
				self::CaptivePortalVoucherExpiry, self::ExpireCaptivePortalVouchers
				=> self::CaptivePortalStatus->value,
			self::RemoveAlias => self::Aliases->value,
			self::EasyRule => self::FirewallRules->value,
			self::EditSchedules, self::RemoveSchedule => self::Schedules->value,
			self::ShaperQueues, self::Limiters, self::EditLimiters, self::ShaperWizard, self::RunShaperWizard, self::QueueStatus => self::Shaper->value,
			self::LimiterInfo => self::DiagnosticStates->value,
			self::DhcpMappingEditor, self::EditDhcpMapping, self::DhcpRegistration, self::EditDhcpRegistration => self::Dhcp->value,
			self::Dhcp6MappingEditor, self::EditDhcp6Mapping, self::Dhcp6Settings, self::EditDhcp6Settings => self::Dhcp6->value,
			self::Dhcp6Leases, self::DeleteDhcp6Lease => self::Interfaces->value,
			self::RemoveInterfaceGroup, self::InterfaceGroupEditor, self::EditInterfaceGroup => self::InterfaceGroups->value,
			self::PortForwards, self::EditPortForward, self::ManagePortForwards, self::EditOutboundMapping, self::OneToOne, self::ManageOneToOne,
				self::EditOneToOne, self::Npt, self::ManageNpt, self::EditNpt => self::OutboundNat->value,
			self::DiagnosticRoutes => self::DiagnosticStates->value,
			self::SystemActivity, self::Smart, self::RunSmartTest, self::Tables, self::ChangeTables => self::DiagnosticStates->value,
			self::ArpTable, self::EditArpTable, self::NdpTable, self::EditNdpTable, self::SocketTable => self::DiagnosticStates->value,
			self::PfInfo, self::PfTop, self::StatesSummary, self::SourceTracking, self::RemoveSourceTracking => self::DiagnosticStates->value,
			self::OpenVpnServers, self::EditOpenVpnServers, self::OpenVpnServerAdvanced, self::OpenVpnClients, self::EditOpenVpnClients,
			self::OpenVpnClientAdvanced, self::OpenVpnOverrides, self::EditOpenVpnOverrides, self::OpenVpnOverrideAdvanced, self::OpenVpnWizard, self::EditOpenVpnWizard => 'vpn.openvpn',
			self::OpenVpnStatus, self::KillOpenVpnClient => self::Interfaces->value,
			self::IpsecPhase1, self::EditIpsecPhase1, self::IpsecPhase2, self::EditIpsecPhase2, self::IpsecMobile, self::EditIpsecMobile,
			self::IpsecKeys, self::RemoveIpsecKey, self::IpsecKeyEditor, self::EditIpsecKey, self::IpsecSettings, self::EditIpsecSettings => self::Ipsec->value,
			self::IpsecLeases, self::IpsecSad, self::DeleteIpsecSa, self::IpsecSpd => self::IpsecStatus->value,
			default => explode(':', $this->value, 2)[0],
		};
	}

	public static function permitsArea(array $grants, array $scopes, string $area, string|array $pageGrant, bool $write, bool $readonly = false): bool {
		if ($write && ($readonly || in_array('user-config-readonly', $grants, true))) {
			return false;
		}
		$prefix = 'api-' . str_replace('.', '-', $area);
		// The administrator marker is added by LocalPrivileges for system administrators only (installed packages register their own grants).
		$permittedGrants = [...(array)$pageGrant, "$prefix-write", LocalPrivileges::ADMINISTRATOR];
		$permittedScopes = ["$area:write"];
		if (!$write) {
			$permittedGrants[] = "$prefix-read";
			$permittedScopes[] = "$area:read";
		}
		return array_intersect($permittedGrants, $grants) !== []
			&& ($scopes === [] || array_intersect($permittedScopes, $scopes) !== []);
	}
}
