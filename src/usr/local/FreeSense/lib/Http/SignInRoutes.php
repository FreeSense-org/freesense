<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use FreeSense\Auth\Accounts\BcryptHasher;
use FreeSense\Auth\{LoginThrottle,PasswordSignIn,SessionKeys,SignInRefused};
use FreeSense\Auth\Servers\{AuthServers,ConfiguredCaRefids,ExternalAuthCache,ExternalAuthenticator,WebGuiAuthSettings};
use FreeSense\Config\ConfigurationStore;

/**
 * POST /api/v1/auth/login is the only unauthenticated write. It needs the matching Origin and the registered
 * `login` command header like the other writes, accepts JSON only, and has a small request limit. POST
 * /api/v1/auth/logout revokes the session key that sends it.
 */
final readonly class SignInRoutes {
	public const string LOGIN = '/api/v1/auth/login';
	public const string LOGOUT = '/api/v1/auth/logout';
	public const string EXPIRED = 'The session has expired. Sign in again.';

	public function __construct(private ConfigurationStore $store, private ?string $origin = null) {}

	/** The command descriptors, in the shape of the registered write forms. The page script carries the same limits. */
	public static function descriptors(): array {
		return [
			'login' => ['path' => self::LOGIN, 'method' => 'POST', 'encoding' => 'json', 'fields' => [
				'username' => ['type' => 'string', 'required' => true, 'label' => 'User name', 'minBytes' => 1, 'maxBytes' => PasswordSignIn::MAX_USER],
				'password' => ['type' => 'string', 'required' => true, 'label' => 'Password', 'minBytes' => 1,
					'maxBytes' => PasswordSignIn::MAX_PASSWORD, 'sensitive' => true]]],
			'logout' => ['path' => self::LOGOUT, 'method' => 'POST', 'encoding' => 'json', 'fields' => []],
		];
	}

	private function service(): PasswordSignIn {
		$directory = $this->store->directory;
		$log = static function (string $line): void { syslog(LOG_AUTH | LOG_NOTICE, $line); };
		$idle = WebGuiAuthSettings::read($this->store->document())->idleSeconds();
		return new PasswordSignIn($this->store, new BcryptHasher(), new LoginThrottle($directory), new SessionKeys($directory, SessionKeys::LIFETIME, $idle),
			$log, ExternalAuthenticator::standard($log, new ExternalAuthCache($directory)), new AuthServers(new ConfiguredCaRefids()));
	}

	/**
	 * The address of the browser. The router only accepts loopback connections, so behind the WebUI proxy the
	 * real address arrives in X-FreeSense-Peer, which the proxy sets itself (client-supplied copies are dropped).
	 */
	public static function clientAddress(array $server): string {
		$remote = (string)($server['REMOTE_ADDR'] ?? '');
		$peer = (string)($server['HTTP_X_FREESENSE_PEER'] ?? '');
		if (in_array($remote, ['127.0.0.1', '::1'], true) && filter_var($peer, FILTER_VALIDATE_IP) !== false) {
			return $peer;
		}
		return $remote;
	}

	public function login(array $server): ManagementResponse {
		FormInput::requireCommand($server, 'login', $this->origin);
		$schema = self::descriptors()['login'];
		$values = FormInput::read($server, $schema);
		try {
			$session = $this->service()->login($values['username'], $values['password'], self::clientAddress($server), time());
		} catch (SignInRefused $refused) {
			return ManagementResponse::error($refused->status, $refused->reason, $refused->getMessage());
		}
		return new ManagementResponse(200, ['data' => $session]);
	}

	public function logout(array $server): ManagementResponse {
		FormInput::requireCommand($server, 'logout', $this->origin);
		FormInput::read($server, ['encoding' => 'json', 'fields' => []]);
		return new ManagementResponse(200, ['data' => ['revoked' => $this->service()->logout($server['HTTP_AUTHORIZATION'] ?? '')]]);
	}

	/** The idle timeout of a session key, checked for every authenticated request. */
	public function active(\DOMDocument $document, array $server): bool {
		return (new SessionKeys($this->store->directory, SessionKeys::LIFETIME, WebGuiAuthSettings::read($document)->idleSeconds()))
			->active($document, $server['HTTP_AUTHORIZATION'] ?? '', time());
	}
}
