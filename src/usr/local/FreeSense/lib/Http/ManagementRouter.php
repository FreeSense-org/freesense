<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use FreeSense\Http\Accounts\AccountsForm;
use FreeSense\Http\Accounts\AccountsView;
use FreeSense\Http\Accounts\AppearanceForm;
use FreeSense\Http\Accounts\CreatePersonalKeyForm;
use FreeSense\Http\Accounts\ProfileForm;
use FreeSense\Http\Dhcp\DhcpLeaseView;
use FreeSense\Http\Dhcp\RouterAdvertisementForm;
use FreeSense\Http\Dhcp\StaticMappingForm;
use FreeSense\Http\Diagnostics\DiagnosticReaders;
use FreeSense\Http\Diagnostics\DnsLookupForm;
use FreeSense\Http\Diagnostics\NeighborView;
use FreeSense\Http\Diagnostics\PfDiagnosticsView;
use FreeSense\Http\Diagnostics\PingForm;
use FreeSense\Http\Diagnostics\ResetStatesForm;
use FreeSense\Http\Diagnostics\RouteTableView;
use FreeSense\Http\Diagnostics\SmartView;
use FreeSense\Http\Diagnostics\SocketView;
use FreeSense\Http\Diagnostics\StateTableView;
use FreeSense\Http\Diagnostics\SystemActivityView;
use FreeSense\Http\Diagnostics\TablesView;
use FreeSense\Http\Diagnostics\TestPortForm;
use FreeSense\Http\Diagnostics\TracerouteForm;
use FreeSense\Http\Dns\AccessListForm;
use FreeSense\Http\Dns\DomainOverrideForm;
use FreeSense\Http\Dns\HostOverrideForm;
use FreeSense\Http\Firewall\DhcpReturnView;
use FreeSense\Http\Firewall\FirewallForm;
use FreeSense\Http\Firewall\OutboundMappingForm;
use FreeSense\Http\Firewall\RuleAccess;
use FreeSense\Http\Interfaces\InterfaceAssignmentForm;
use FreeSense\Http\Interfaces\InterfaceGroupForm;
use FreeSense\Http\Interfaces\NicSettingsForm;
use FreeSense\Http\Interfaces\NicSettingsView;
use FreeSense\Http\Interfaces\StaticIpv6Form;
use FreeSense\Http\Logs\FilterLogView;
use FreeSense\Http\Logs\RemoteSyslogActivationForm;
use FreeSense\Http\Logs\RemoteSyslogForm;
use FreeSense\Http\Packages\ConfirmedPackagePage;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Http\Routing\GatewayGroupForm;
use FreeSense\Http\Routing\GatewayStatusView;
use FreeSense\Http\Routing\StaticRoutingForm;
use FreeSense\Http\System\NoticeForm;
use FreeSense\Http\System\NoticeView;
use FreeSense\Http\System\RestApiSettingsForm;
use FreeSense\Http\Update\ZfsStatusView;
use FreeSense\Http\OpenVpn\OpenVpnStatusForm;
use DOMDocument;
use DOMXPath;
use FreeSense\Auth\ApiIdentity;
use FreeSense\System\SetupGuide\ManagementAddressGuard;
use FreeSense\System\SetupGuide\SetupGuideMarker;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ChangeAttribution;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dhcp\StaticMappings;
use FreeSense\Dns\ResolverOptions;
use FreeSense\Dns\ResolverSettings;
use FreeSense\Dns\HostOverrideCatalog;
use FreeSense\Dns\DomainOverrideCatalog;
use FreeSense\Firewall\Activation\ActivationConflict;
use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\Nat\ForwardSeparators;
use FreeSense\Firewall\Nat\OutboundNat;
use FreeSense\Firewall\Nat\OutboundMappings;
use FreeSense\Firewall\Nat\PortForwards;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Notifications\NoticeInbox;
use FreeSense\Auth\LoginThrottle;
use FreeSense\System\RestApi\{RestApiLastUsed,RestApiRequestLog,RestApiRuntime,RestApiSettings};
use FreeSense\System\SystemStatus;
use FreeSense\Web\AdminAccessSettings;
use FreeSense\Live\StatusTickets;
use FreeSense\Network\Interfaces\WanAddress;
use FreeSense\Web\{AccountProfile,DashboardLayout,PackageWidget};

/* Bind the local browser, status API and independent firewall permissions to one front controller. */
final readonly class ManagementRouter {
	private \FreeSense\Language\Translations $translations;

	private static function resolverOverview(\DOMDocument $document): array {
		$settings = ResolverSettings::fromDocument($document);
		return $settings->forwarding() + ['service' => $settings->serviceSettings(), 'custom' => \FreeSense\Http\Dns\ResolverCustomForm::draft($document)];
	}

	public function __construct(private string $prefix, private string $configDir,
		private string $webOrigin, private string $liveDir, private int $livePort, private ?\Closure $stateReader = null,
		private ?\Closure $dhcpReturnReader = null, private ?\Closure $routeReader = null,
		private ?\Closure $gatewayReader = null, private ?\Closure $gatewayHistory = null, private ?SystemStatus $systemStatus = null,
		private ?\Closure $groupStatusReader = null, private ?\Closure $dhcpLeaseReader = null,
		/** Optional closures keyed `info`, `top`, `summary` and `sources` for the packet filter diagnostics. */
		private ?array $pfReaders = null,
		private ?\Closure $nicSettings = null, private ?\Closure $accounts = null,
		private ?DiagnosticReaders $diagnosticReaders = null,
		private ?array $neighborReaders = null, private ?NoticeInbox $notices = null, private ?RestApiRequestLog $requestLog = null,
		private ?RestApiRuntime $apiRuntime = null) {
		// One set of catalogues and translators for every request this router answers; files are re-read only when they change.
		$this->translations = new \FreeSense\Language\Translations(new \FreeSense\Language\Catalogues($prefix . '/share/FreeSense/lang'));
	}

	private static function configurationHistory(ConfigurationStore $store, array $query, bool $canRestore): ManagementResponse {
		if (!array_key_exists('revision', $query)) {
			return isset($query['against'])
				? ManagementResponse::error(422, 'invalid_revision', 'Select the earlier configuration revision.')
				: new ManagementResponse(200, ['data' => $store->backupIndex()]);
		}
		$id = $query['revision'];
		$against = $query['against'] ?? 'current';
		$format = \FreeSense\Validation\TextFormat::ConfigurationRevision;
		if (!$format->accepts($id) || ($against !== 'current' && !$format->accepts($against)) || $against === $id) {
			return ManagementResponse::error(422, 'invalid_revision', 'Select a listed configuration revision.');
		}
		try {
			return new ManagementResponse(200, ['data' => ['revision'=>$id] + $store->compareBackup($id, $canRestore, $against) + ($against === 'current' ? [] : ['against'=>$against])]);
		} catch (\DomainException $error) {
			return ManagementResponse::error(422, 'invalid_revision', $error->getMessage());
		} catch (\OutOfBoundsException) {
			return ManagementResponse::error(404, 'not_found', 'The selected configuration revision is unavailable.');
		}
	}

	public function socketOrigin(): ?string {
		return $this->webOrigin !== '' && $this->liveDir !== '' && $this->livePort > 0 && $this->livePort <= 65535
			? 'ws://127.0.0.1:' . $this->livePort : null;
	}

	/** @return array<string,SystemCommand> every core command, as registered by the features */
	public static function systemCommands(string $prefix = '/usr/local'): array {
		$commands = [];
		foreach (ManagementRoute::features() as $feature) {
			foreach ($feature->commands() as $id => $command) {
				if (isset($commands[$id])) {
					throw new \LogicException("Command registered twice: $id");
				}
				$commands[$id] = $command;
			}
		}
		return $commands;
	}

	/** Answer one request, then record it in the REST API request log when the saved level asks for it. */
	public function dispatch(array $server): ManagementResponse {
		$started = hrtime(true);
		$language = new RequestLanguage();
		try {
			$response = $this->answer($server, $language);
		} catch (FormError $error) {
			$response = $error->response();
		}
		$response = (new ResponseTranslation($this->translations, $this->configDir))->apply($response, $language);
		$this->record($server, $response, (int)((hrtime(true) - $started) / 1000000));
		return $response;
	}

	private function record(array $server, ManagementResponse $response, int $milliseconds): void {
		$uri = (string)($server['REQUEST_URI'] ?? '');
		// The sign-in and sign-out of the WebUI are not API traffic.
		if (!str_starts_with($uri, PageCatalog::API_PREFIX . '/') || str_starts_with($uri, PageCatalog::API_PREFIX . '/auth/')
			|| !is_readable($this->configDir . '/config.xml')) {
			return;
		}
		try {
			$document = (new ConfigurationStore($this->configDir))->document();
			$identity = ApiIdentity::authenticate($document, $server['HTTP_AUTHORIZATION'] ?? '', time());
			// The WebUI is itself a client of these paths: only API keys are logged and counted as used.
			if ($identity?->session === true) {
				return;
			}
			$key = $identity === null ? '' : substr($identity->credentialBinding(), 0, 12);
			$client = SignInRoutes::clientAddress($server);
			$packet = $response->packet();
			if ($identity !== null) {
				(new RestApiLastUsed($this->configDir))->record($key, $client, time());
			}
			($this->requestLog ?? new RestApiRequestLog())->write(RestApiSettings::read($document), ['t' => time(), 'ip' => $client,
				'm' => (string)($server['REQUEST_METHOD'] ?? ''), 'p' => $uri, 's' => $packet['status'], 'ms' => $milliseconds, 'k' => $key,
				'u' => $identity?->username ?? '', 'l' => RestApiAccess::listenerId($server),
				'c' => is_array($packet['body']) ? (string)($packet['body']['error']['code'] ?? '') : '',
				'ua' => (string)($server['HTTP_USER_AGENT'] ?? '')]);
		} catch (\Throwable) {
			// Logging never changes the answer.
		}
	}

	private function answer(array $server, RequestLanguage $language): ManagementResponse {
		$host = $server['HTTP_HOST'] ?? '';
		if (!in_array($server['REMOTE_ADDR'] ?? '', ['127.0.0.1', '::1'], true)
			|| !preg_match('/\A(?:127\.0\.0\.1|\[::1\])(?::([1-9][0-9]{0,4}))?\z/', $host, $port)
			|| (int)($port[1] ?? 80) !== (int)($server['SERVER_PORT'] ?? 0)) {
			return ManagementResponse::error(403, 'loopback_required', 'Use the local management address.');
		}
		$uri = $server['REQUEST_URI'] ?? '';
		// Diagnostic query size, syntax and interface checks follow reader authorization.
		$beforeQuery = strstr($uri, '?', true);
		[$path, $raw] = in_array($beforeQuery, [StateTableView::PATH, DhcpLeaseView::PATH, RouteTableView::PATH, GatewayStatusView::PATH,
			GatewayStatusView::HISTORY, GatewayStatusView::GROUP_PATH, FilterLogView::PATH, FilterLogView::LIVE_PATH], true)
			? [$beforeQuery, ''] : ManagementRoute::splitUri($uri);
		if (in_array($beforeQuery, [...NeighborView::PATHS, ...SocketView::PATHS], true)) {
			[$path, $raw] = [$beforeQuery, ''];
		}
		if (in_array($beforeQuery, PfDiagnosticsView::PATHS, true)) {
			[$path, $raw] = [$beforeQuery, ''];
		}
		if (in_array($path, PfDiagnosticsView::PAGES, true)) {
			$raw = '';
		}
		// System diagnostics validate their own query after reader authorization.
		if (in_array($path, [SystemActivityView::PAGE, SystemActivityView::PATH, SmartView::PAGE, SmartView::PATH, TablesView::PAGE, TablesView::PATH], true)) {
			$raw = '';
		}
		$route = ManagementRoute::resolve($path);
		$page = in_array($route, [ManagementRoute::CatalogData, ManagementRoute::CatalogAsset], true) ? PageCatalog::standard()->match($path) : null;
		$form = null;
		$commandId = '';
		foreach (self::systemCommands($this->prefix) as $id => $candidate) {
			if ($candidate->path() === $path) {
				$form = $candidate;
				$commandId = $id;
				break;
			}
		}
		$packages = [];
		$package = null;
		$packagePage = null;
		$moduleFile = null;
		$extensionRoute = $route === null && preg_match('~^/(?:vpn|status|services|system|assets/packages)/~', $path);
		if ($form instanceof DashboardForm || in_array($route, [ManagementRoute::SignIn, ManagementRoute::Identity, ManagementRoute::Forms,
			ManagementRoute::Packages, ManagementRoute::ServiceInventory], true)
			|| $extensionRoute || str_starts_with($path, '/api/v1/packages/')) {
			$packages = PackageRegistration::installed($this->prefix);
			if ($extensionRoute) {
				foreach ($packages as $item) {
					if ($item->pagePath === $path) {
						$route = ManagementRoute::Shell;
						$packagePage = $item;
						break;
					}
					if ($item->module !== null && $path === '/assets/packages/' . $item->module . '/page.js') {
						if (($moduleFile = $this->confinedModule($path)) !== null) {
							$route = ManagementRoute::Script;
						}
						break;
					}
				}
			}
			$id = str_starts_with($path, '/api/v1/packages/') ? explode('/', $path)[4] : '';
			$package = $packages[$id] ?? null;
			if ($package?->downloadPath() === $path || $package?->archivePath() === $path) {
				$route = ManagementRoute::PackageDownload;
			}
			foreach ($package?->commands ?? [] as $id => $registration) {
				if ($registration['path'] === $path) {
					$form = $package;
					$commandId = $id;
					break;
				}
			}
		}
		if ($route === null && $form === null) {
			return ManagementResponse::error(404, 'not_found', 'No such resource.');
		}
		$plain = RestApiAccess::plainRefusal($server);
		if ($plain !== null) {
			return $plain;
		}
		$method = $server['REQUEST_METHOD'] ?? '';
		$write = $form !== null && $method === 'PUT';
		if (!$write && $method !== $route?->method()) {
			$allow = implode(', ', array_filter([$route?->method(), $form === null ? null : 'PUT']));
			return ManagementResponse::error(405, 'method_not_allowed', 'This method is unavailable on this route.', ['Allow' => $allow]);
		}
		try {
			if ($write && $raw !== '') {
				throw new \InvalidArgumentException('Unexpected query.');
			}
			if (!$write && $route === ManagementRoute::PackageDetail && $package !== null) {
				$query = $package->query($raw);
			} elseif ($packagePage !== null) {
				$query = $packagePage->query($raw);
			} else {
				$queryPage = $raw !== '' && in_array($route, [ManagementRoute::Shell, ManagementRoute::CatalogData], true) ? PageCatalog::standard()->match($path) : null;
				$query = $queryPage !== null ? $queryPage->page->query($raw) : ($write || $route === ManagementRoute::PackageDownload
					|| in_array($path, [StateTableView::PAGE, DhcpLeaseView::PAGE, RouteTableView::PAGE, GatewayStatusView::PAGE, FilterLogView::PAGE,
					FilterLogView::LIVE_PAGE, '/firewall'], true) ? [] : (preg_match(StaticMappingForm::EDITOR_PAGES, $path) === 1
					? ManagementRoute::decodeQuery($raw,['lease','reservation']) : (
					in_array($path,[PingForm::PAGE,TracerouteForm::PAGE,DnsLookupForm::PAGE],true)
					? ManagementRoute::decodeQuery($raw,['host']) : $route->query($raw))));
			}
		} catch (\InvalidArgumentException) {
			return ManagementResponse::error(400, 'invalid_query', 'Check the query field names and values.');
		}
		if ($route === ManagementRoute::CatalogAsset) {
			// The module is allowed by the catalogue. The file must still exist inside the installed asset directory.
			if (($moduleFile = $this->confinedModule($path)) === null) {
				return ManagementResponse::error(404, 'not_found', 'No such resource.');
			}
		}
		if (!$write && ($file = $moduleFile ?? $route->publicFile()) !== null) {
			return ManagementResponse::asset($this->prefix, $file, localSignIn: true,
				keySignIn: $file === ManagementRoute::Shell->publicFile() && is_readable($this->configDir . '/config.xml')
					&& AdminAccessSettings::keySignInEnabled(fn() => (new ConfigurationStore($this->configDir))->document()));
		}
		$store = new ConfigurationStore($this->configDir);
		$document = $store->document();
		$language->note($document);
		$signIn = new SignInRoutes($store, $this->webOrigin !== '' ? $this->webOrigin : null);
		if ($route === ManagementRoute::Login) {
			if (RestApiAccess::listenerId($server) !== '') {
				return ManagementResponse::error(404, 'not_found', 'No such resource.');
			}
			return $signIn->login($server);
		}
		$identity = ApiIdentity::authenticate($document, $server['HTTP_AUTHORIZATION'] ?? '', time());
		$language->note($document, $identity);
		// A listener serves only the API of its keys; the sign-in service belongs to the WebUI.
		$refused = RestApiAccess::refusal($document, $identity, $server, SignInRoutes::clientAddress($server));
		if ($refused !== null) {
			return $refused;
		}
		if ($identity !== null && !$signIn->active($document, $server)) {
			return ManagementResponse::error(401, 'session_expired', SignInRoutes::EXPIRED, ['WWW-Authenticate' => 'Bearer']);
		}
		if ($identity === null) {
			// Failed keys on a listener (often reachable from outside) are written for login protection, as on the WebUI sign-in.
			if (RestApiAccess::listenerId($server) !== '' && ($server['HTTP_AUTHORIZATION'] ?? '') !== '') {
				syslog(LOG_AUTH | LOG_NOTICE, \FreeSense\Auth\PasswordSignIn::guardLine(LoginThrottle::normalize(SignInRoutes::clientAddress($server))));
			}
			return ManagementResponse::error(401, 'unauthorized', 'A valid API key is required.', ['WWW-Authenticate' => 'Bearer']);
		}
		if ($route === ManagementRoute::Logout) {
			return $signIn->logout($server);
		}
		$permission = $write ? ($form instanceof SystemCommand ? $form->permission() : null) : ($page?->permission() ?? $route->permission());
		if (!$identity->served() || ($permission !== null && !$identity->allows($permission))
			|| ($package !== null && !$package->allowed($identity, $write))) {
			return ManagementResponse::error(403, 'forbidden', 'The credential cannot access this resource.');
		}
		if ($write) {
			return $this->write($store, $commandId, $form, $server, $form instanceof DashboardForm ? PackageWidget::visible($packages,$identity) : []);
		}
		if ($route === ManagementRoute::SignIn) {
			FormInput::requireCommand($server, 'signIn');
			FormInput::read($server, ['encoding' => 'json', 'fields' => []]);
			AdminAccessSettings::recordLogin($document, $identity->username, SignInRoutes::clientAddress($server));
			if ($identity->localAccount) {
				try {
					// First sign-in of an imported or older account: it gets its default profile record.
					\FreeSense\Web\UserProfiles::ensure($store->directory, $identity->preferenceOwner);
				} catch (\RuntimeException) {
					// The defaults apply until the private directory can hold the record.
				}
			}
		}
		$visible = array_filter($packages, static fn(PackageRegistration $item): bool => $item->allowed($identity));
		return match ($route) {
			ManagementRoute::SignIn, ManagementRoute::Identity => ManagementStatus::session($identity, $visible !== [],
				browserTitle: $route === ManagementRoute::SignIn ? AdminAccessSettings::title($document, $identity->username) : null,
				account: $route === ManagementRoute::SignIn ? (new AccountProfile($document,$identity))->badge() : null, servicePages: array_values(array_map(
				static fn(PackageRegistration $item): array => ['id' => $item->id, 'title' => $item->menuTitle ?? $item->title],
				array_filter($visible, static fn(PackageRegistration $item): bool => $item->menu === 'Services' && $item->pagePath === null))),
				states: $identity->allows(ApiPermission::DiagnosticStates), logs: $identity->allows(ApiPermission::FirewallLogs), liveLogs: $identity->allows(ApiPermission::LiveFirewallLogs),
				gatewayStatus: $identity->allows(ApiPermission::GatewayStatus), dashboard: $identity->allows(ApiPermission::Dashboard),
				packagePages: array_values(array_map(static fn(PackageRegistration $item): array => $item->navigation(),
					array_filter($visible, static fn(PackageRegistration $item): bool => $item->pagePath !== null))),
					pages: PageCatalog::standard()->navigationFor($identity), menu: new DocumentMenuFacts($document),
					setupGuide: self::setupGuide($store, $document, $identity)),
			ManagementRoute::Ping => new ManagementResponse(200,['data'=>(new PingForm())->draft($document)]),
			ManagementRoute::Traceroute => new ManagementResponse(200,['data'=>(new TracerouteForm())->draft($document)]),
			ManagementRoute::TestPort => new ManagementResponse(200,['data'=>(new TestPortForm())->draft($document)]),
			ManagementRoute::ResetStates => new ManagementResponse(200,['data'=>(new ResetStatesForm())->draft($document)]),
			ManagementRoute::Profile => new ManagementResponse(200, ['data'=>(new AccountProfile($document,$identity))->read()]),
			ManagementRoute::TwoFactorAccount => \FreeSense\Http\Accounts\TwoFactorView::account($document, $identity),
			ManagementRoute::KeyRecipients => \FreeSense\Http\Accounts\KeyRecipientView::read($document,$identity,$query),
			ManagementRoute::AllKeyInventory, ManagementRoute::MyKeyInventory => new ManagementResponse(200, ['data'=>
				(new \FreeSense\Auth\ApiKeyInventory($document,$identity,$route === ManagementRoute::AllKeyInventory,(new RestApiLastUsed($store->directory))->read()))->read((int)($query['page'] ?? 1),time(),$query)]),
			ManagementRoute::OwnSessions => new ManagementResponse(200, ['data'=>(new \FreeSense\Auth\OwnSessions($document,$identity,
				new \FreeSense\Auth\SessionKeys($store->directory,\FreeSense\Auth\SessionKeys::LIFETIME,\FreeSense\Auth\Servers\WebGuiAuthSettings::read($document)->idleSeconds())))->read(time())]),
			ManagementRoute::PersonalKeys => new ManagementResponse(200, ['data'=>(new \FreeSense\Auth\PersonalApiKeys($document,$identity))->read(time())]),
			ManagementRoute::SystemInfo => new ManagementResponse(200, [
				'data'=>($this->systemStatus ?? new SystemStatus())->info($document,time(),filemtime($store->directory . '/config.xml') ?: null)]),
			ManagementRoute::SystemMetrics => new ManagementResponse(200, ['data'=>($this->systemStatus ?? new SystemStatus())->live(time())]),
			ManagementRoute::ZfsStatus => new ManagementResponse(200, ['data'=>ZfsStatusView::zfs()]),
			ManagementRoute::StorageStatus => new ManagementResponse(200, ['data'=>ZfsStatusView::storage()]),
			ManagementRoute::Notices, ManagementRoute::NoticeCount => NoticeView::read($route, $this->notices ?? NoticeInbox::standard()),
			ManagementRoute::DashboardLayout => new ManagementResponse(200,['data'=>(new DashboardLayout($store->directory,$identity,PackageWidget::visible($packages,$identity)))->read()]),
			ManagementRoute::Appearance => new ManagementResponse(200, ['data' =>
				(new \FreeSense\Web\AccountAppearance($store->directory,$identity))->read() + [
					'fields' => \FreeSense\Web\AccountAppearance::fields($identity),
					'choiceLabels' => \FreeSense\Web\AccountAppearance::choices($identity,$this->translations->catalogues()),
					'systemLanguage' => \FreeSense\Web\AccountAppearance::systemLanguage($document,$this->translations->catalogues()),
				]]),
			ManagementRoute::Language => LanguageView::read($this->translations->catalogues(),
				$store->directory, $document, $identity, $query, $server),
			ManagementRoute::Forms => $this->forms($identity, $visible, $document),
			ManagementRoute::OpenApi => new ManagementResponse(200, \FreeSense\System\RestApi\OpenApiDocument::build(\FreeSense\System\RestApi\RestApiExplorer::endpoints($identity, $this->prefix))),
			ManagementRoute::ConfigurationHistory => self::configurationHistory($store, $query, $identity->allows(ApiPermission::RestoreConfigurationHistory)),
			ManagementRoute::GatewayHistory => GatewayStatusView::history($store,$document,$uri,$this->gatewayHistory),
			ManagementRoute::GatewayGroupStatus => GatewayStatusView::groups($store,$server,$this->groupStatusReader),
			ManagementRoute::GatewayStatus => GatewayStatusView::snapshot($store,$document,$uri,$this->gatewayReader),
			ManagementRoute::DhcpLeases => DhcpLeaseView::snapshot($uri,$this->dhcpLeaseReader),
			ManagementRoute::Routes => RouteTableView::snapshot($document,$uri,$this->routeReader),
			ManagementRoute::SystemActivity => SystemActivityView::snapshot($uri, ($this->diagnosticReaders ?? new DiagnosticReaders())->activity),
			ManagementRoute::Smart => SmartView::snapshot($uri, ($this->diagnosticReaders ?? new DiagnosticReaders())->smart),
			ManagementRoute::Tables => TablesView::snapshot($document, $uri, ($this->diagnosticReaders ?? new DiagnosticReaders())->tables),
			ManagementRoute::ArpTable => NeighborView::snapshot('arp', $document, $uri, $this->neighborReaders['arp'] ?? null),
			ManagementRoute::NdpTable => NeighborView::snapshot('ndp', $document, $uri, $this->neighborReaders['ndp'] ?? null),
			ManagementRoute::SocketTable => SocketView::snapshot($uri, $this->neighborReaders['sockets'] ?? null),
			ManagementRoute::States => StateTableView::snapshot($document, $uri, $this->stateReader),
			ManagementRoute::PfInfo => PfDiagnosticsView::info($uri, $this->pfReaders['info'] ?? null),
			ManagementRoute::PfTop => PfDiagnosticsView::top($uri, $this->pfReaders['top'] ?? null),
			ManagementRoute::StatesSummary => PfDiagnosticsView::summary($uri, $this->pfReaders['summary'] ?? null),
			ManagementRoute::SourceTracking => PfDiagnosticsView::sources($document, $uri, $this->pfReaders['sources'] ?? null),
			ManagementRoute::FilterLog, ManagementRoute::LiveFilterLog => FilterLogView::snapshot($document, $uri, $identity, $route === ManagementRoute::LiveFilterLog),
			ManagementRoute::DefaultRuleLogging => new ManagementResponse(200,['data'=>\FreeSense\Firewall\Automatic\DefaultRuleLogging::fromDocument($document)->draft()]),
			ManagementRoute::LogPolicy => new ManagementResponse(200,['data'=>\FreeSense\System\Logs\LogPolicy::draft($document)
				+ ['levels'=>\FreeSense\System\Logs\LogPolicy::LEVELS,'formats'=>\FreeSense\System\Logs\LogPolicy::FORMATS]]),
			ManagementRoute::LogStorage => new ManagementResponse(200,['data'=>\FreeSense\Firewall\FilterLog\FilterLogRotation::draft($document)]),
			ManagementRoute::LogDisplay => new ManagementResponse(200,['data'=>\FreeSense\Web\LogDisplay::draft($document)
				+ ['descriptionChoices'=>\FreeSense\Web\LogDisplay::DESCRIPTIONS]]),
			ManagementRoute::FilterLogSummary => FilterLogView::summary($document, $uri),
			ManagementRoute::ServiceInventory => new ManagementResponse(200, ['data' => (new \FreeSense\System\ServiceInventory())->snapshot($packages)]),
			ManagementRoute::RemoteSyslog => new ManagementResponse(200,['data'=>(new RemoteSyslogForm())->draft($document)]),
			ManagementRoute::RemoteSyslogActivation => RemoteSyslogActivationForm::status($store,$document),
			ManagementRoute::Packages => new ManagementResponse(200, ['data' => array_values(array_map(
				static fn(PackageRegistration $item): array => ['id' => $item->id, 'title' => $item->title], $visible))]),
			ManagementRoute::PackageDownload => $package->readFile($document, $identity, $raw, $path === $package->archivePath()),
			ManagementRoute::PackageDetail => $this->packageDetail($package, $identity, $document, $query),
			ManagementRoute::FirewallRules => $this->rules($store, $document, $identity),
			ManagementRoute::FirewallPortAliases => new ManagementResponse(200, ['data' => AliasCatalog::Ports->draft($document)]),
			ManagementRoute::FirewallUrlAliases => \FreeSense\Http\Firewall\UrlAliasForm::listing($document),
				ManagementRoute::FirewallAliases => new ManagementResponse(200, ['data' => AliasCatalog::Addresses->draft($document)]),
			ManagementRoute::PortForwards => new ManagementResponse(200, ['data' => PortForwards::draft($document)
				+ ['separator_revision' => ForwardSeparators::draft($document)['revision'], 'separators' => ForwardSeparators::rows($document)]]),
			ManagementRoute::NptMappings => new ManagementResponse(200, ['data' => \FreeSense\Firewall\Nat\NptMappings::draft($document)]),
			ManagementRoute::OneToOneMappings => new ManagementResponse(200, ['data' => \FreeSense\Firewall\Nat\OneToOneMappings::draft($document)]),
			ManagementRoute::OutboundMappings => new ManagementResponse(200, ['data' => OutboundMappingForm::listing($document)]),
			ManagementRoute::OutboundNat => new ManagementResponse(200, ['data' => array_diff_key(OutboundMappings::draft($document), ['mappings' => true])]),
			ManagementRoute::LiveTicket => $this->ticket($server, $identity),
			ManagementRoute::StaticIpv6Settings => new ManagementResponse(200, ['data' => StaticIpv6Form::draft($document)]),
			ManagementRoute::NicSettings, ManagementRoute::NicSettingsAdapter, ManagementRoute::NicSettingsProfile =>
				NicSettingsView::read($route, $path, ($this->nicSettings ?? NicSettingsView::service(...))($store)),
			ManagementRoute::AccountUsers, ManagementRoute::AccountUser, ManagementRoute::AccountGroups, ManagementRoute::AccountGroup,
			ManagementRoute::AccountPrivileges => AccountsView::read($route, $query, ($this->accounts ?? AccountsView::service(...))($store),
				AccountsView::holder($document, $identity)),
			ManagementRoute::WanSettings => new ManagementResponse(200, ['data' => WanAddress::draft($document)]),
			ManagementRoute::Gateways => StaticRoutingForm::listing($store, $document, 'gateways'),
			ManagementRoute::StaticRoutes => StaticRoutingForm::listing($store, $document, 'routes'),
			ManagementRoute::GatewayEditor => StaticRoutingForm::editor($document, 'gateways', $path),
			ManagementRoute::GatewayGroups, ManagementRoute::GatewayGroupEditor => GatewayGroupForm::view($store,$document,$path),
			ManagementRoute::StaticRouteEditor => StaticRoutingForm::editor($document, 'routes', $path),
			ManagementRoute::InterfaceGroups => InterfaceGroupForm::listing($document),
			ManagementRoute::InterfaceGroupEditor => InterfaceGroupForm::editor($document, $path),
			ManagementRoute::DhcpServer => \FreeSense\Http\Dhcp\DhcpServerPage::read($document, $path),
			ManagementRoute::DhcpRegistration => new ManagementResponse(200, ['data'=>\FreeSense\Dns\DhcpRegistration::global($document)
				+ ['server' => \FreeSense\Dhcp\GlobalSettings::read($document)]]),
			ManagementRoute::DhcpMappings => new ManagementResponse(200, ['data'=>\FreeSense\Http\Dhcp\DhcpServerPage::tabs($document, basename(dirname($path)))
				+ StaticMappings::snapshot($document, basename(dirname($path)))]),
			ManagementRoute::DhcpMappingEditor => (isset($query['lease']) || isset($query['reservation'])) && (!$identity->allows(ApiPermission::DhcpLeases)
				|| !$identity->allows(ApiPermission::EditDhcpMapping))
				? ManagementResponse::error(403,'forbidden','This key cannot open static mappings from DHCP leases.')
				: StaticMappingForm::editor($document,$path,$query['lease'] ?? null,$this->dhcpLeaseReader,$query['reservation'] ?? null),
			ManagementRoute::RouterAdvertisement => new ManagementResponse(200, ['data' => RouterAdvertisementForm::snapshot($store, $document,
				str_starts_with(basename($path), 'opt') ? basename($path) : 'lan')]),
			ManagementRoute::DnsForwarders => new ManagementResponse(200, ['data' => self::resolverOverview($document)]),
			ManagementRoute::DnsAdvanced => new ManagementResponse(200, ['data' => ResolverOptions::snapshot($document)]),
			ManagementRoute::DnsAccessLists => new ManagementResponse(200,['data'=>\FreeSense\Dns\AccessLists::draft($document)]),
			ManagementRoute::DnsAccessEditor => AccessListForm::detail($document,$path),
			ManagementRoute::DnsDomains => new ManagementResponse(200, ['data' => DomainOverrideCatalog::snapshot($document)]),
			ManagementRoute::DnsDomainEditor => DomainOverrideForm::editor($document, $path),
			ManagementRoute::CatalogData => $this->catalogData($page, $store, $document, $path, $query, $identity),
			ManagementRoute::DnsHost => HostOverrideForm::editor($document, $path),
			ManagementRoute::Interfaces, ManagementRoute::InterfaceDetail, ManagementRoute::InterfaceWidget =>
				ManagementStatus::interfaces($route, $path, $query, $document, $identity),
			default => throw new \LogicException('The resolved management operation requires a handler.'),
		};
	}

	/** @return ?array{pending:bool,confirm:bool} null unless the caller may run the Setup Guide */
	private static function setupGuide(ConfigurationStore $store, DOMDocument $document, ApiIdentity $identity): ?array {
		if (!$identity->unrestricted() || !AccountsView::holder($document, $identity)->superuser()) {
			return null;
		}
		$waiting = (new ManagementAddressGuard($store->directory))->read();
		return ['pending' => (new SetupGuideMarker($store->directory))->pending(), 'confirm' => ($waiting['deadline'] ?? null) !== null];
	}

	/** The caller was authorized against the page grant before this runs. */
	private function catalogData(?PageMatch $page, ConfigurationStore $store, DOMDocument $document, string $path, array $query, ApiIdentity $identity): ManagementResponse {
		$class = $page?->page->reader;
		if ($class === null || !is_subclass_of($class, PageReader::class)) {
			return ManagementResponse::error(404, 'not_found', 'No such resource.');
		}
		$reader = new $class();
		return $reader instanceof IdentityPageReader ? $reader->readFor($store, $document, $path, $query, $identity) : $reader->read($store, $document, $path, $query);
	}

	/** A catalogue or package module is served only when it resolves inside the installed asset directory. */
	private function confinedModule(string $path): ?array {
		$asset = 'www' . $path;
		$base = realpath($this->prefix);
		$actual = realpath($this->prefix . '/' . $asset);
		return $base !== false && $actual !== false && is_file($actual)
			&& $actual === $base . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $asset) ? [$asset, 'text/javascript'] : null;
	}

	private function packageDetail(?PackageRegistration $package, ApiIdentity $identity, DOMDocument $document, array $query): ManagementResponse {
		if ($package === null) {
			return ManagementResponse::error(404, 'not_found', 'No installed package page.');
		}
		try {
			$values = $package->values($query,$document,$identity);
		} catch (\FreeSense\Validation\InvalidField $error) {
			return FormError::validation($error, $package->queryFields, 'Check the package query.')->response();
		} catch (FormError $error) {
			return $error->response();
		}
		$data = ['id' => $package->id, 'title' => $package->title, 'values' => $values,
			'operations' => $package->allowed($identity, true) ? array_keys($package->commands) : []] + $package->downloads($document, $identity);
		if ($package->queryFields !== []) {
			$data['queryFields'] = $package->queryFields;
		}
		return new ManagementResponse(200, ['data' => $data]);
	}

	private function rules(ConfigurationStore $store, DOMDocument $doc, ApiIdentity $user): ManagementResponse {
		$draft = RuleAccess::draft($doc, $user);
		$draft += RuleAccess::routing($store,$doc,$draft['rules'],$user->ruleRoles(true) === null);
		$draft += RuleAccess::schedules($doc, $draft['rules']);
		$draft += \FreeSense\Http\Firewall\RuleListView::read($doc, $draft['rules'], $user->ruleRoles(false));
		$draft += DhcpReturnView::read($store, $doc, $user, $draft['rules'], $this->dhcpReturnReader);
		$draft['outbound_nat'] = $user->allows(ApiPermission::OutboundNat) ? OutboundNat::mode($doc) : null;
		return new ManagementResponse(200, ['data' => $draft]);
	}

	private function forms(ApiIdentity $identity, array $packages, DOMDocument $document): ManagementResponse {
		$forms = [];
		foreach (self::systemCommands($this->prefix) as $id => $form) {
			if ($form instanceof ProfileForm && !$identity->localAccount) continue;
			if ($form instanceof \FreeSense\Http\System\FleetChangeForm && !\FreeSense\Http\System\FleetChangeForm::allowed($document,$identity)) continue;
			if ($form === \FreeSense\Http\Accounts\AccountsForm::FleetConsent && !\FreeSense\Http\Backup\FullAdministrator::allows($document,$identity)) continue;
			if ($identity->allows($form->permission())) {
				$schema = match (true) {
					$form instanceof DashboardForm => $form->schema($document, PackageWidget::visible($packages,$identity)),
					$form instanceof CreatePersonalKeyForm => $form->schema($document,$identity),
					$form instanceof AppearanceForm => $form->schema($document, $identity),
					default => $form->schema($document),
				};
				$forms[$id] = in_array($form, [FirewallForm::SaveRules, FirewallForm::ImportRules], true)
					? RuleAccess::descriptor($schema, $identity) : $schema;
			}
		}
		foreach ($packages as $package) {
			if ($package->allowed($identity, true)) {
				$forms += $package->commands;
			}
		}
		$data = ['operations' => (object)$forms];
		if ($identity->allows(ApiPermission::DiagnosticStates)) {
			$data['reads'] = ['states' => StateTableView::descriptor($document)];
		}
		if ($identity->allows(ApiPermission::SystemStatus)) {
			$data['reads']['systemInfo'] = ['path'=>SystemStatus::INFO,'encoding'=>'json','fields'=>(object)[]];
			$data['reads']['systemMetrics'] = ['path'=>SystemStatus::LIVE,'encoding'=>'json','fields'=>(object)[]];
			$data['reads']['zfsStatus'] = ZfsStatusView::descriptor(ZfsStatusView::PATH);
			$data['reads']['storageStatus'] = ZfsStatusView::descriptor(ZfsStatusView::STORAGE_PATH);
		}
		if ($identity->allows(ApiPermission::GatewayGroupStatus)) {
			$data['reads']['gatewayGroupStatus'] = ['path'=>GatewayStatusView::GROUP_PATH,'encoding'=>'json','fields'=>(object)[]];
		}
		if ($identity->allows(ApiPermission::GatewayStatus)) {
			$data['reads']['gatewayStatus'] = GatewayStatusView::descriptor();
			$data['reads']['gatewayHistory'] = GatewayStatusView::historyDescriptor();
		}
		if ($identity->allows(ApiPermission::DhcpLeases)) {
			$data['reads']['dhcpLeases'] = DhcpLeaseView::descriptor();
		}
		if ($identity->allows(ApiPermission::OpenVpnStatus)) {
			$data['reads']['openvpnStatus'] = ['path'=>OpenVpnStatusForm::PATH,'encoding'=>'json','fields'=>(object)[]];
		}
		if ($identity->allows(ApiPermission::DiagnosticRoutes)) {
			$data['reads']['routes'] = RouteTableView::descriptor($document);
		}
		if ($identity->allows(ApiPermission::SystemActivity)) {
			$data['reads']['systemActivity'] = SystemActivityView::descriptor();
		}
		if ($identity->allows(ApiPermission::Smart)) {
			$data['reads']['smart'] = SmartView::descriptor();
		}
		if ($identity->allows(ApiPermission::Tables)) {
			$data['reads']['tables'] = TablesView::descriptor();
		}
		if ($identity->allows(ApiPermission::ArpTable)) {
			$data['reads']['arp'] = NeighborView::descriptor('arp', $document);
		}
		if ($identity->allows(ApiPermission::NdpTable)) {
			$data['reads']['ndp'] = NeighborView::descriptor('ndp', $document);
		}
		if ($identity->allows(ApiPermission::SocketTable)) {
			$data['reads']['sockets'] = SocketView::descriptor();
		}
		foreach (['pfInfo' => ApiPermission::PfInfo, 'pfTop' => ApiPermission::PfTop, 'statesSummary' => ApiPermission::StatesSummary,
			'sourceTracking' => ApiPermission::SourceTracking] as $name => $permission) {
			if ($identity->allows($permission)) {
				$data['reads'][$name] = PfDiagnosticsView::descriptors()[$name];
			}
		}
		if ($identity->allows(ApiPermission::LiveFirewallLogs)) {
			$data['reads']['liveFirewallLogs'] = FilterLogView::descriptor($document, true);
		}
		if ($identity->allows(ApiPermission::FirewallLogs)) {
			$data['reads']['firewallLogs'] = FilterLogView::descriptor($document);
		}
		return new ManagementResponse(200, ['data' => $data]);
	}

	private function write(ConfigurationStore $store, string $commandId, SystemCommand|PackageRegistration $form, array $server,array $widgets): ManagementResponse {
		try {
			return $this->writeCommand($store, $commandId, $form, $server, $widgets);
		} finally {
			ChangeAttribution::end();
		}
	}

	private function writeCommand(ConfigurationStore $store, string $commandId, SystemCommand|PackageRegistration $form, array $server,array $widgets): ManagementResponse {
		$core = $form instanceof SystemCommand;
		FormInput::requireCommand($server, $commandId);
		// Validate against the same schema the client was given: choices such as certificates and interfaces come from the
		// saved configuration (without it, an enum falls back to its empty list and refuses every real value).
		$schema=$form instanceof DashboardForm ? $form->schema(null,$widgets) : ($core ? $form->schema($store->document()) : $form->commands[$commandId]);
		$values = FormInput::read($server,$schema);
		$authorize = static function (DOMDocument $doc) use ($server, $form, $core, $schema, $commandId): ApiIdentity {
			$user = ApiIdentity::authenticate($doc, $server['HTTP_AUTHORIZATION'] ?? '', time());
			if ($user === null || !$user->admitted($doc)
				|| !($core ? $user->allows($form->permission()) : $form->allowed($user, true))) {
				throw new FormError(403, 'forbidden', 'Access changed. Sign in again.');
			}
			// The configuration history names who saved this change and what it was (pinned revision username and description).
			ChangeAttribution::begin($user->username . '@' . SignInRoutes::clientAddress($server),
				is_string($schema['label'] ?? null) ? $schema['label'] : ChangeAttribution::sentence($commandId));
			return $user;
		};
		if ($core) {
			$data = match (true) {
				$form instanceof DashboardForm => $form->execute($store,$values,$authorize,$this->prefix),
				$form instanceof NicSettingsForm => $form->execute($store,$values,$authorize,($this->nicSettings ?? NicSettingsView::service(...))($store)),
				$form instanceof InterfaceAssignmentForm => $form->execute($store,$values,$authorize,$this->prefix),
				$form instanceof AccountsForm => $form->execute($store,$values,$authorize,($this->accounts ?? AccountsView::service(...))($store)),
				$form instanceof \FreeSense\Http\Accounts\TwoFactorForm => $form->execute($store,$values,$authorize,SignInRoutes::clientAddress($server)),
				$form instanceof NoticeForm => $form->execute($store,$values,$authorize,$this->notices ?? NoticeInbox::standard()),
				$form instanceof RestApiSettingsForm => $form->execute($store,$values,$authorize,SignInRoutes::clientAddress($server),$this->requestLog,$this->apiRuntime),
				$form instanceof \FreeSense\Http\System\RestApiLogForm => $form->execute($store,$values,$authorize,$this->requestLog),
				$form instanceof \FreeSense\Http\System\RestApiListenerForm =>$form->execute($store,$values,$authorize,$this->apiRuntime),
				default => $form->execute($store,$values,$authorize),
			};
		} else {
			try {
				$execute = static function (DOMDocument $doc, ?SavedCandidate $active = null) use ($authorize, $form, $values, $commandId): array {
					$identity = null;
					if ($active === null) {
						$identity = $authorize($doc);
					}
					$provider = $form->provider();
					if ($provider instanceof Packages\IdentityAwarePackagePage && $identity !== null) {
						$provider = $provider->forIdentity($identity);
					}
					$action = substr($commandId, strlen("package.{$form->id}."));
					if ($active !== null) {
						if (!$provider instanceof ConfirmedPackagePage) {
							throw new \RuntimeException('This package cannot activate under confirmed policy.');
						}
						return $provider->executeConfirmed($action, $values, $doc, $active);
					}
					return $provider->execute($action, $values, $doc);
				};
				$data = ($form->commands[$commandId]['requiresActivePolicy'] ?? false)
					? PolicyActivation::forStore($store)->withActive($execute, $authorize) : $store->editDocument($execute);
			} catch (ActivationConflict $error) {
				throw new FormError(409, 'activation_conflict', $error->getMessage());
			} catch (Packages\PackageRefused $error) {
				throw new FormError(409, 'package_refused', $error->getMessage());
			} catch (\DomainException) {
				throw new FormError(409, 'revision_conflict', 'The package state changed. Refresh it before submitting.');
			} catch (\InvalidArgumentException $error) {
				throw FormError::validation($error, $form->commands[$commandId]['fields'], 'The package rejected the submitted values.');
			}
		}
		return new ManagementResponse(200, ['data' => $data]);
	}

	private function ticket(array $server, ApiIdentity $identity): ManagementResponse {
		FormInput::requireCommand($server, 'liveTicket');
		$origin = $server['HTTP_ORIGIN'] ?? '';
		if ($this->webOrigin !== '' && $origin !== $this->webOrigin) {
			return ManagementResponse::error(403, 'origin_required', 'Open this action from the local management page.');
		}
		FormInput::read($server, ['encoding' => 'json', 'fields' => []]);
		$socket = $this->socketOrigin();
		if ($socket === null) {
			return ManagementResponse::error(503, 'live_unavailable', 'Live statistics are offline.');
		}
		$ticket = (new StatusTickets($this->liveDir))->issue($identity, $origin);
		return ManagementResponse::liveTicket($ticket, $socket);
	}
}
