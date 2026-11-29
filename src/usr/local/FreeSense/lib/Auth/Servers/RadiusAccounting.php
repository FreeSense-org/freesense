<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Servers;

use Closure;

/**
 * RADIUS Accounting-Request (RFC 2866) over an injectable transport: the request authenticator and the answer are checked
 * with the shared secret. Integer attributes are given as integers, addresses and text as strings.
 */
final readonly class RadiusAccounting {
	public const int REQUEST = 4;
	public const int RESPONSE = 5;

	/** @param ?Closure(int):string $random */
	public function __construct(private RadiusTransport $transport, private ?Closure $random = null) {}

	/**
	 * @param list<array{int,int|string}> $attributes
	 * @return bool whether the server acknowledged the record
	 * @throws RadiusFailure when the server cannot be used
	 */
	public function send(AuthServer $server, array $attributes): bool {
		$secret = $server->text('radius_secret');
		if ($secret === '') throw new RadiusFailure('The shared secret is not set.');
		$body = '';
		foreach ($attributes as [$type, $value]) {
			$bytes = is_int($value) ? pack('N', $value & 0xffffffff) : substr($value, 0, 253);
			if ($bytes !== '') $body .= chr($type) . chr(2 + strlen($bytes)) . $bytes;
		}
		$id = ord(($this->random === null ? random_bytes(1) : ($this->random)(1))[0]);
		$header = pack('CCn', self::REQUEST, $id, 20 + strlen($body));
		$authenticator = md5($header . str_repeat("\0", 16) . $body . $secret, true);
		$answer = $this->transport->exchange($server->host(), $server->number('radius_acct_port', 1813), $header . $authenticator . $body,
			min(120, $server->number('radius_timeout', 5)));
		if ($answer === null || strlen($answer) < 20) return false;
		$length = unpack('n', substr($answer, 2, 2))[1];
		if (ord($answer[0]) !== self::RESPONSE || ord($answer[1]) !== $id || $length < 20 || $length > strlen($answer)) return false;
		$expected = md5(substr($answer, 0, 4) . $authenticator . substr($answer, 20, $length - 20) . $secret, true);
		return hash_equals($expected, substr($answer, 4, 16));
	}
}
