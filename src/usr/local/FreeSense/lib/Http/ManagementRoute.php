<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use FreeSense\Auth\ApiPermission;

/*
 * The management namespace maps public paths to operations, never to requested filenames. The enum names the routes; each
 * feature registers its paths, public files, grants and commands in its FeatureRoutes class.
 */
enum ManagementRoute {
	public const string LIVE_TICKET_PATH = '/api/v1/status/live-ticket';
	case Shell;
	case CatalogData;
	case CatalogAsset;
	case SignIn;
	case SystemInfo;
	case SystemMetrics;
	case SystemWidgetScript;
	case ZfsStatus;
	case StorageStatus;
	case StorageWidgetScript;
	case DashboardWidgetsScript;
	case DashboardLayout;
	case DashboardScript;
	case Notices;
	case NoticeCount;
	case NoticesScript;
	case NoticesStyles;
	case StatusShell;
	case Script;
	case CommandsScript;
	case FormatsScript;
	case SettingsFormScript;
	case RouterAdvertisementScript;
	case OpenVpnEditorScript;
	case OpenVpnWidgetScript;
	case FirewallScript;
	case PortForwardScript;
	case OneToOneScript;
	case OneToOneMappings;
	case NptScript;
	case NatListScript;
	case ShaperCommonScript;
	case NptMappings;
	case OutboundMappingScript;
	case OutboundMappings;
	case RoutesScript;
	case DnsLookupScript;
	case StatesScript;
	case PfInfo;
	case PfTop;
	case StatesSummary;
	case SourceTracking;
	case PfScript;
	case DiagnosticFiltersScript;
	case DefaultRuleLogging;
	case LogStorage;
	case LogPolicy;
	case LogDisplay;
	case LogDisplayScript;
	case RemoteSyslog;
	case RemoteSyslogActivation;
	case RemoteSyslogScript;
	case FilterLogScript;
	case FilterLog;
	case LiveFilterLog;
	case FilterLogSummary;
	case FilterLogSummaryScript;
	case Routes;
	case SystemActivity;
	case Smart;
	case Tables;
	case SystemDiagnosticsScript;
	case SystemDiagnosticsStyles;
	case ArpTable;
	case NdpTable;
	case SocketTable;
	case NeighborsScript;
	case SocketsScript;
	case Ping;
	case Traceroute;
	case TestPort;
	case TestPortScript;
	case ResetStates;
	case ResetStatesScript;
	case States;
	case Styles;
	case AppearanceStyles;
	case EarlyAppearanceScript;
	case BootstrapStyles;
	case BootstrapScript;
	case BootstrapModule;
	case IconClose;
	case IconCheck;
	case IconIndeterminate;
	case IconChevron;
	case IconSearch;
	case IconFavicon;
	case ThemeStyles;
	case FontStyles;
	case FontAwesomeStyles;
	case IconsScript;
	case PageParts;
	case LegacyPages;
	case PageIntro;
	case RobotoLight;
	case RobotoRegular;
	case RobotoMedium;
	case RobotoBold;
	case RobotoItalic;
	case FontAwesomeSolid;
	case FontAwesomeRegular;
	case FontAwesomeBrands;
	case UiScript;
	case FieldTypesScript;
	case ProgressScript;
	case SelectScript;
	case NotifyScript;
	case LiveScript;
	case LiveChartScript;
	case ApplyChangesScript;
	case RecordListScript;
	case ServiceActionsScript;
	case ServicesWidgetScript;
	case UplotScript;
	case UplotStyles;
	case LiveChartStyles;
	case NavigationScript;
	case LanguageScript;
	case Language;
	case AppearanceScript;
	case PersonalKeysScript;
	case PersonalKeys;
	case OwnSessions;
	case MyKeyInventory;
	case AllKeyInventory;
	case KeyRecipients;
	case KeyInventoryScript;
	case IssueKeyScript;
	case Appearance;
	case Profile;
	case TwoFactorAccount;
	case TwoFactorAccountScript;
	case TwoFactorEnrolmentScript;
	case QrCodeScript;
	case Identity;
	case Interfaces;
	case InterfaceDetail;
	case InterfaceWidget;
	case FirewallRules;
	case FirewallAliases;
	case FirewallPortAliases;
	case AliasScript;
	case FirewallUrlAliases;
	case UrlAliasScript;
	case ConfigurationImportScript;
	case PortForwards;
	case OutboundNat;
	case DnsForwarders;
	case DnsAdvanced;
	case DnsAccessLists;
	case DnsAccessEditor;
	case DnsAccessScript;
	case DnsDomains;
	case DnsDomainEditor;
	case DnsDomainsScript;
	case ConfigurationHistory;
	case ConfigurationHistoryScript;
	case BackupFileScript;
	case GatewayStatus;
	case ServiceInventory;
	case ServiceInventoryScript;
	case CentralManagementScript;
	case GatewayGroupStatus;
	case GatewayHistory;
	case GatewayStatusScript;
	case DhcpLeases;
	case DhcpLeasesScript;
	case DnsHost;
	case DnsResolverScript;
	case DhcpServer;
	case DhcpServerScript;
	case DhcpMappings;
	case DhcpRegistration;
	case DhcpMappingEditor;
	case DhcpMappingsScript;
	case RouterAdvertisement;
	case WanSettings;
	case Gateways;
	case GatewayEditor;
	case GatewayGroups;
	case GatewayGroupEditor;
	case GatewayGroupsScript;
	case StaticRoutes;
	case StaticRouteEditor;
	case StaticRoutingScript;
	case InterfaceGroups;
	case InterfaceGroupEditor;
	case InterfaceGroupsScript;
	case StaticIpv6Settings;
	case NicSettings;
	case NicSettingsAdapter;
	case NicSettingsProfile;
	case NicSettingsScript;
	case InterfaceDevicesScript;
	case NicSettingsStyles;
	case InterfaceIpv6Script;
	case InterfaceLinkScript;
	case InterfaceWirelessScript;
	case AccountUsers;
	case AccountUser;
	case AccountGroups;
	case AccountGroup;
	case AccountPrivileges;
	case AccountsScript;
	case AccountsStyles;
	case CertificatesScript;
	case CertificatesStyles;
	case PackagesScript;
	case CaptivePortalScript;
	case LiveTicket;
	case Login;
	case Logout;
	case SignInScript;
	case Forms;
	case OpenApi;
	case Packages;
	case PackageDetail;
	case PackageDownload;

	/** Every feature registration; a new feature adds one line here. */
	public const array FEATURES = [
		CoreRoutes::class,
		Accounts\AccountsRoutes::class,
		Backup\BackupRoutes::class,
		CaptivePortal\CaptivePortalRoutes::class,
		Certificates\CertificatesRoutes::class,
		Dhcp\DhcpRoutes::class,
		Diagnostics\DiagnosticsRoutes::class,
		Dns\DnsRoutes::class,
		Dns\ForwarderRoutes::class,
		DynamicDns\DynamicDnsRoutes::class,
		WakeOnLan\WakeOnLanRoutes::class,
		Firewall\FirewallRoutes::class,
		Interfaces\InterfacesRoutes::class,
		IgmpProxy\IgmpProxyRoutes::class,
		Snmp\SnmpRoutes::class,
		Upnp\UpnpRoutes::class,
		Ipsec\IpsecRoutes::class,
		Logs\LogsRoutes::class,
		Ntp\NtpRoutes::class,
		OpenVpn\OpenVpnRoutes::class,
		Packages\PackagesRoutes::class,
		PppServer\PppServerRoutes::class,
		Routing\RoutingRoutes::class,
		System\SystemRoutes::class,
		Update\UpdateRoutes::class,
	];

	public static function splitUri(string $uri): array {
		if (strlen($uri) > 2048) {
			throw new FormError(414, 'uri_too_long', 'The request URL is too long.');
		}
		return array_pad(explode('?', $uri, 2), 2, '');
	}

	public static function resolve(string $path): ?self {
		$table = self::registrations();
		if (isset($table['paths'][$path])) {
			return $table['paths'][$path];
		}
		foreach ($table['patterns'] as $pattern => $route) {
			if (preg_match($pattern, $path)) {
				return $route;
			}
		}
		return PageCatalog::standard()->route($path);
	}

	public function method(): string {
		if ($this === self::Login || $this === self::Logout) {
			return 'POST';
		}
		return in_array($this, [self::LiveTicket, self::SignIn], true) ? 'POST' : 'GET';
	}

	public function publicFile(): ?array {
		return self::registrations()['assets'][$this->name] ?? null;
	}

	public function permission(): ?ApiPermission {
		$grants = self::registrations()['grants'];
		if (!array_key_exists($this->name, $grants)) {
			throw new \LogicException("The route {$this->name} has no registered grant.");
		}
		return $grants[$this->name];
	}

	/** @return list<FeatureRoutes> */
	public static function features(): array {
		static $features = null;
		return $features ??= array_map(static fn(string $class): FeatureRoutes => new $class(), self::FEATURES);
	}

	/** The merged lookup tables. A path, pattern, file or grant registered twice is a programming error. */
	private static function registrations(): array {
		static $table = null;
		if ($table !== null) {
			return $table;
		}
		$merged = ['paths' => [], 'patterns' => [], 'assets' => [], 'grants' => []];
		$add = static function (string $kind, string $key, mixed $value) use (&$merged): void {
			if (array_key_exists($key, $merged[$kind])) {
				throw new \LogicException("Registered twice in $kind: $key");
			}
			$merged[$kind][$key] = $value;
		};
		foreach (self::features() as $feature) {
			foreach ($feature->paths() as $path => $route) {
				$add('paths', $path, $route);
			}
			foreach ($feature->patterns() as $pattern => $route) {
				$add('patterns', $pattern, $route);
			}
			foreach ($feature->assets() as [$route, $file, $type]) {
				$add('assets', $route->name, [$file, $type]);
			}
			foreach ($feature->grants() as $row) {
				foreach (array_slice($row, 1) as $route) {
					$add('grants', $route->name, $row[0]);
				}
			}
		}
		return $table = $merged;
	}

	/** Decode only declared scalar keys. Reject duplicate or bracketed inputs before PHP collapses them. */
	public function query(string $raw): array {
		$fields = match ($this) {
			self::Interfaces => ['if'],
			self::Language => ['lang'],
			self::MyKeyInventory, self::AllKeyInventory => ['page','q','state','access'],
			self::KeyRecipients => ['search','uid'],
			self::InterfaceWidget => ['name'],
			self::ConfigurationHistory => ['revision', 'against'],
			self::DhcpMappingEditor => ['lease','reservation'],
			self::AccountUser, self::AccountGroup => ['name'],
			default => [],
		};
		$values = self::decodeQuery($raw, $fields);
		if (in_array($this, [self::AccountUser, self::AccountGroup], true)
			&& (!isset($values['name']) || $values['name'] === '' || strlen($values['name']) > 64 || count($values) !== 1)) {
			throw new \InvalidArgumentException('Name one user or group.');
		}
		if ($this === self::KeyRecipients) {
			if (count($values)>1 || (isset($values['search']) && !preg_match('/\A[A-Za-z0-9_.@-]{0,32}\z/',$values['search']))
				|| (isset($values['uid']) && (!preg_match('/\A(?:0|[1-9][0-9]{0,9})\z/',$values['uid']) || (int)$values['uid']>4294967294))) {
				throw new \InvalidArgumentException('Invalid key owner query.');
			}
			return $values;
		}
		if (isset($values['page']) && !preg_match('/\A[1-9][0-9]{0,5}\z/',$values['page'])) {
			throw new \InvalidArgumentException('Invalid inventory page.');
		}
		if (in_array($this, [self::MyKeyInventory, self::AllKeyInventory], true)) {
			if (!preg_match('/\A[A-Za-z0-9_.@ -]{0,64}\z/', $values['q'] ?? '') || !in_array($values['state'] ?? '', ['', 'active', 'unavailable', 'revoked', 'expired'], true)
				|| !in_array($values['access'] ?? '', ['', 'ro', 'rw'], true)) {
				throw new \InvalidArgumentException('Invalid key filter.');
			}
			return $values;
		}
		foreach ($values as $value) {
			if (strlen($value) > 512 || preg_match('/[^A-Za-z0-9_ ,.-]/', $value)) {
				throw new \InvalidArgumentException('Invalid query value.');
			}
		}
		return $values;
	}

	public static function decodeQuery(string $raw, array $fields): array {
		$values = [];
		foreach ($raw === '' ? [] : explode('&', $raw) as $pair) {
			if (preg_match('/%(?![0-9a-f]{2})/i', $pair)) {
				throw new \InvalidArgumentException('Invalid URL encoding.');
			}
			[$key, $value] = array_pad(explode('=', $pair, 2), 2, '');
			$key = urldecode($key);
			$value = urldecode($value);
			if (!in_array($key, $fields, true) || array_key_exists($key, $values)) {
				throw new \InvalidArgumentException('Unexpected, repeated or invalid query field.');
			}
			$values[$key] = $value;
		}
		return $values;
	}
}
