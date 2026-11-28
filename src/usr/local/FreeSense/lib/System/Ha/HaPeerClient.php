<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

/**
 * Talks to the management API of the other node: sign in with the saved user name and password, send one command, sign out.
 * Messages come from the fixed table of HaPeerFailure; text from the peer is never copied into a message, a log or the status.
 */
final readonly class HaPeerClient {
	public const string LOGIN = '/api/v1/auth/login';
	public const string LOGOUT = '/api/v1/auth/logout';
	public function __construct(private HaPeerTransport $transport) {}

	/**
	 * Sign in, run $use with a session, sign out. The sign-out never changes the outcome.
	 * @param callable(HaPeerSession):mixed $use
	 * @return array{0:mixed,1:string} the result and the SHA-256 fingerprint of the certificate the peer presented
	 * @throws HaPeerFailure
	 */
	public function run(HaPeerTarget $target, string $username, string $password, callable $use): array {
		$origin = 'https://' . $target->authority();
		$login = $this->transport->send($target, 'POST', self::LOGIN, ['Content-Type' => 'application/json', 'Origin' => $origin, 'X-FreeSense-Command' => 'login'],
			json_encode(['username' => $username, 'password' => $password], JSON_THROW_ON_ERROR));
		$fingerprint = $login->fingerprint;
		$token = $login->json()['data']['token'] ?? null;
		if ($login->status !== 200 || !is_string($token) || preg_match('/\Afsk_[0-9a-f]{12}_[A-Za-z0-9_-]{43}\z/', $token) !== 1) {
			throw HaPeerFailure::fromResponse($login, $fingerprint, 'unauthorized');
		}
		$session = new HaPeerSession($this->transport, $target, $origin, $token, $fingerprint);
		try {
			return [$use($session), $fingerprint];
		} finally {
			try {
				$this->transport->send($target, 'POST', self::LOGOUT, ['Content-Type' => 'application/json', 'Origin' => $origin, 'X-FreeSense-Command' => 'logout',
					'Authorization' => 'Bearer ' . $token], '{}');
			} catch (HaPeerFailure) {
				// The session key expires on its own.
			}
		}
	}
}
