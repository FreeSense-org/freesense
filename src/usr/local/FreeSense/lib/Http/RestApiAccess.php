<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use DOMDocument;
use FreeSense\Auth\ApiIdentity;
use FreeSense\System\RestApi\RestApiListeners;
use FreeSense\System\RestApi\RestApiNetworks;
use FreeSense\System\RestApi\RestApiSettings;

/**
 * Where System > REST API restricts a request. A browser session is the WebUI itself and is never restricted on the WebUI port.
 * Every other key is external API access: the Enable switch, "Serve the API on the WebUI port too" and the allowed networks apply
 * on the WebUI port; a listener has its own read-only switch and allowed networks and serves no browser session; the plain HTTP
 * port of "Allow HTTP" is such a listener with the general networks. The listener is named by X-FreeSense-Listener, which only a
 * listener's web server sets (the WebUI proxy drops client headers).
 */
final class RestApiAccess {
	public static function listenerId(array $server): string {
		return (string)($server['HTTP_X_FREESENSE_LISTENER'] ?? '');
	}

	/**
	 * The plain HTTP port carries API keys only. A password (any other Authorization scheme, a cookie, the sign-in and sign-out
	 * paths) is refused before the credential or the request is processed; a session key is refused by refusal().
	 */
	public static function plainRefusal(array $server): ?ManagementResponse {
		if (self::listenerId($server) !== RestApiListeners::HTTP_ID) {
			return null;
		}
		$authorization = (string)($server['HTTP_AUTHORIZATION'] ?? '');
		$path = (string)parse_url((string)($server['REQUEST_URI'] ?? ''), PHP_URL_PATH);
		if (($authorization !== '' && preg_match('/\ABearer fsk_[0-9a-f]{12}_[a-zA-Z0-9_-]{43}\z/i', trim($authorization)) !== 1)
			|| (string)($server['HTTP_COOKIE'] ?? '') !== '' || isset($server['PHP_AUTH_USER'])
			|| str_starts_with($path, '/api/v1/auth/') || str_starts_with($path, '/api/v1/session/')) {
			return ManagementResponse::error(403, 'https_required', 'Only API keys are accepted over plain HTTP.');
		}
		return null;
	}

	public static function refusal(DOMDocument $document, ?ApiIdentity $identity, array $server, string $client): ?ManagementResponse {
		$settings = RestApiSettings::read($document);
		$id = self::listenerId($server);
		if ($id !== '') {
			$listener = RestApiListeners::find($document, $id);
			// A parameter for a listener that is gone or disabled: refuse rather than fall back to the WebUI port's rules.
			if ($listener === null || !$listener->enable || !$settings->enabled) {
				return ManagementResponse::error(404, 'not_enabled', 'Management API access is disabled.');
			}
			$networks = $listener->networks() ?: $settings->networks;
			if ($networks !== [] && !RestApiNetworks::contains($networks, $client)) {
				return ManagementResponse::error(403, 'network_not_allowed', 'This address may not use the API.');
			}
			if ($identity?->session === true) {
				return ManagementResponse::error(403, 'session_not_allowed', 'A listener serves API keys only.');
			}
			if ($listener->readonly && !in_array($server['REQUEST_METHOD'] ?? '', ['GET', 'HEAD'], true)) {
				return ManagementResponse::error(403, 'listener_read_only', 'This listener allows only requests that do not change anything.');
			}
			return null;
		}
		// A credential that no longer resolves (an expired session) gets the normal 401, so a WebUI tab returns to sign-in.
		// A request without any credential is still refused by the settings before anything is read.
		if ($identity?->session === true || ($identity === null && ($server['HTTP_AUTHORIZATION'] ?? '') !== '')) {
			return null;
		}
		if ($identity !== null && !$identity->admitted($document)) {
			return ManagementResponse::error(404, 'not_enabled', 'Management API access is disabled.');
		}
		if ($settings->enabled && !$settings->guiApi) {
			return ManagementResponse::error(404, 'not_served', 'The API is not served on the WebUI port.');
		}
		if ($settings->enabled && !$settings->allows($client)) {
			return ManagementResponse::error(403, 'network_not_allowed', 'This address may not use the API.');
		}
		return null;
	}
}
