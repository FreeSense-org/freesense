<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use Closure;
use DOMDocument;
use DOMXPath;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Auth\LanManagement;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Live\LanLiveSessions;
use FreeSense\Live\StatusTicketContext;
use FreeSense\Live\WebUiLiveEndpoint;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\RestApi\RestApiSettings;

/* Only these listener parameters cross the worker boundary. The broker repeats route and endpoint validation. */
final readonly class LanManagementRead {
	public const int TICKET_BODY_LIMIT = 64;
	private const array PARAMETERS = ['HTTPS', 'SERVER_ADDR', 'SERVER_PORT', 'REMOTE_ADDR', 'HTTP_HOST', 'HTTP_ORIGIN',
		'REQUEST_METHOD', 'REQUEST_URI', 'HTTP_AUTHORIZATION', 'HTTP_X_FREESENSE_COMMAND', 'CONTENT_TYPE', 'CONTENT_LENGTH'];

	public static function parameters(array $server, string $body = ''): array {
		$fields = [];
		foreach (self::PARAMETERS as $name) {
			$fields[$name] = $server[$name] ?? '';
		}
		$fields['entity64'] = base64_encode($body);
		return $fields;
	}

	public static function socketOrigin(array $fields): ?string {
		if (($fields['HTTPS'] ?? '') !== 'on' || !is_string($fields['SERVER_ADDR'] ?? null)
			|| !is_string($fields['SERVER_PORT'] ?? null) || !preg_match('/\A[1-9][0-9]{0,4}\z/', $fields['SERVER_PORT'])) {
			return null;
		}
		try {
			return 'wss' . substr(StatusTicketContext::httpsOrigin($fields['SERVER_ADDR'], (int)$fields['SERVER_PORT']), 5);
		} catch (\InvalidArgumentException) {
			return null;
		}
	}

	/** A null asset directory is the privileged service, which serves protected operations only. */
	public static function dispatch(array $fields, ?string $assetPrefix, Closure $protectedRead): ManagementResponse {
		if (array_keys($fields) !== [...self::PARAMETERS, 'entity64'] || count(array_filter($fields, 'is_string')) !== count($fields)
			|| $fields['HTTPS'] !== 'on' || !filter_var($fields['SERVER_ADDR'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)
			|| !filter_var($fields['REMOTE_ADDR'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)
			|| !preg_match('/\A[1-9][0-9]{0,4}\z/', $fields['SERVER_PORT']) || (int)$fields['SERVER_PORT'] > 65535) {
			return ManagementResponse::error(403, 'listener_required', 'Use the paired LAN management address.');
		}
		$host = $fields['SERVER_ADDR'];
		$withPort = $host . ':' . $fields['SERVER_PORT'];
		$authorities = $fields['SERVER_PORT'] === '443' ? [$host, $withPort] : [$withPort];
		if (!in_array($fields['HTTP_HOST'], $authorities, true) || ($fields['HTTP_ORIGIN'] !== ''
			&& !in_array($fields['HTTP_ORIGIN'], array_map(static fn(string $a): string => 'https://' . $a, $authorities), true))) {
			return ManagementResponse::error(403, 'wrong_authority', 'Use the paired LAN management address.');
		}
		$ticket = explode('?', $fields['REQUEST_URI'], 2)[0] === ManagementRoute::LIVE_TICKET_PATH;
		$method = $ticket ? 'POST' : 'GET';
		if ($fields['REQUEST_METHOD'] !== $method) {
			return ManagementResponse::error(405, 'method_not_allowed', 'The method is unavailable on this route.', ['Allow' => $method]);
		}
		if ($ticket && str_contains($fields['REQUEST_URI'], '?')) {
			return ManagementResponse::error(400, 'invalid_query', 'The live ticket command accepts no query.');
		}
		try {
			[$path, $raw] = ManagementRoute::splitUri($fields['REQUEST_URI']);
			$route = ManagementRoute::resolve($path);
			if ($route === null) {
				return ManagementResponse::error(404, 'not_found', 'No such resource.');
			}
			$query = $route->query($raw);
		} catch (FormError $error) {
			return $error->response();
		} catch (\InvalidArgumentException) {
			return ManagementResponse::error(400, 'invalid_query', 'Check the query field names and values.');
		}
		$file = $route->publicFile();
		if ($assetPrefix !== null && $file !== null && in_array($route, [ManagementRoute::StatusShell, ManagementRoute::Styles,
			ManagementRoute::AppearanceStyles, ManagementRoute::EarlyAppearanceScript, ManagementRoute::BootstrapStyles,
				ManagementRoute::BootstrapScript, ManagementRoute::BootstrapModule, ManagementRoute::IconClose, ManagementRoute::IconCheck,
				ManagementRoute::IconIndeterminate, ManagementRoute::IconChevron, ManagementRoute::ThemeStyles, ManagementRoute::FontStyles,
				ManagementRoute::FontAwesomeStyles, ManagementRoute::IconsScript, ManagementRoute::PageParts, ManagementRoute::LegacyPages,
				ManagementRoute::RobotoLight, ManagementRoute::RobotoRegular, ManagementRoute::RobotoMedium, ManagementRoute::RobotoBold,
				ManagementRoute::RobotoItalic, ManagementRoute::FontAwesomeSolid, ManagementRoute::FontAwesomeRegular,
				ManagementRoute::FontAwesomeBrands, ManagementRoute::UiScript, ManagementRoute::FieldTypesScript, ManagementRoute::ProgressScript,
				ManagementRoute::LiveScript, ManagementRoute::LiveChartScript, ManagementRoute::UplotScript, ManagementRoute::UplotStyles,
				ManagementRoute::LiveChartStyles, ManagementRoute::NavigationScript, ManagementRoute::LanguageScript,
			ManagementRoute::Script, ManagementRoute::CommandsScript, ManagementRoute::FormatsScript, ManagementRoute::FirewallScript,
			ManagementRoute::PortForwardScript, ManagementRoute::SettingsFormScript], true)) {
			return ManagementResponse::asset($assetPrefix, $file);
		}
		if (!in_array($route, [ManagementRoute::Identity, ManagementRoute::LiveTicket, ManagementRoute::Interfaces,
			ManagementRoute::InterfaceDetail, ManagementRoute::InterfaceWidget], true)) {
			return ManagementResponse::error(403, 'forbidden', 'This resource is unavailable over LAN management.');
		}
		if (strlen($fields['HTTP_AUTHORIZATION']) > 128) {
			return self::unauthorized();
		}
		return $protectedRead($fields, $route, $path, $query);
	}

	public function __construct(private ConfigurationStore $store, private ?SnapshotCollector $collector = null,
		private ?LanLiveSessions $live = null) {}

	public function read(array $fields, ManagementRoute $route, string $path, array $query): ManagementResponse {
		$doc = $this->store->document();
		// The enabled WebUI sends only the live ticket here; its pages go to the front controller.
		$web = $route === ManagementRoute::LiveTicket ? WebUiLiveEndpoint::fromDocument($doc) : null;
		$listener = $web ?? LanManagement::fromDocument($doc);
		if ($listener === null || $listener->liveListener() !== [$fields['SERVER_ADDR'], (int)$fields['SERVER_PORT']]
			|| !$listener->allowsClient($fields['REMOTE_ADDR'])) {
			return ManagementResponse::error(403, 'not_paired', 'The client or management endpoint is unavailable.');
		}
		if ($web !== null) {
			$identity = $this->webIdentity($doc, $fields);
		} else {
			$listener->requireBinding($doc);
			$identity = $listener->authenticate($doc, $fields['HTTP_AUTHORIZATION'], time());
		}
		if ($identity === null || !$identity->allows(ApiPermission::Interfaces)) {
			return self::unauthorized();
		}
		if ($route === ManagementRoute::Identity) {
			return ManagementStatus::session($identity, false, $this->live?->available() === true);
		}
		if ($route !== ManagementRoute::LiveTicket) {
			return ManagementStatus::interfaces($route, $path, $query, $doc, $identity, $this->collector);
		}
		try {
			$origin = StatusTicketContext::origin($listener);
			FormInput::requireCommand($fields, 'liveTicket', $origin);
			$length = $fields['CONTENT_LENGTH'];
			$body = base64_decode($fields['entity64'], true);
			if (strlen($length) > 10 || (ctype_digit($length) && (int)$length > self::TICKET_BODY_LIMIT)
				|| ($body !== false && strlen($body) > self::TICKET_BODY_LIMIT)) {
				throw new FormError(413, 'too_large', 'The live ticket request exceeds its size limit.');
			}
			if ($body === false || $length !== (string)strlen($body)) {
				throw new FormError(400, 'invalid_body', 'The live ticket request is incomplete.');
			}
			FormInput::read($fields, ['encoding' => 'json', 'fields' => []], $body);
			if ($this->live?->available() !== true) {
				return ManagementResponse::error(503, 'live_unavailable', 'Live statistics are offline.');
			}
			$ticket = $this->live->issue($listener, $identity, $fields['REMOTE_ADDR']);
			return ManagementResponse::liveTicket($ticket, 'wss' . substr($origin, 5));
		} catch (FormError $error) {
			return $error->response();
		} catch (\DomainException|\InvalidArgumentException) {
			return ManagementResponse::error(403, 'forbidden', 'The live statistics authorization changed.');
		}
	}

	/** The checks of the front controller for a bearer credential: API access, allowed network and a live session. */
	private function webIdentity(DOMDocument $doc, array $fields): ?ApiIdentity {
		if (!(new DOMXPath($doc))->evaluate('boolean(/freesense/restapi/enable)')
			|| !RestApiSettings::read($doc)->allows($fields['REMOTE_ADDR'])) {
			return null;
		}
		$identity = ApiIdentity::authenticate($doc, $fields['HTTP_AUTHORIZATION'], time());
		return $identity !== null && (new SignInRoutes($this->store, null))->active($doc, $fields) ? $identity : null;
	}

	private static function unauthorized(): ManagementResponse {
		return ManagementResponse::error(401, 'unauthorized', 'A valid paired API key is required.', ['WWW-Authenticate' => 'Bearer']);
	}
}
