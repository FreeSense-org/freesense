<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Servers;

use Closure;

/**
 * RADIUS Access-Request over an injectable transport (RFC 2865, Message-Authenticator per RFC 3579). It sends PAP or CHAP-MD5,
 * checks that the answer carries the right Response Authenticator for the shared secret (so a wrong secret or a spoofed answer is
 * never taken for a reject), and reads the Class attributes. MS-CHAPv1 and v2 are stored and selectable but not built yet: they
 * need the legacy DES and MD4 primitives; a request with them fails with a clear message instead of falling back to PAP.
 * The shared secret and the password never appear in a message.
 */
final readonly class RadiusClient {
	public const int ACCESS_REQUEST = 1;
	public const int ACCESS_ACCEPT = 2;
	public const int ACCESS_REJECT = 3;
	public const int ACCESS_CHALLENGE = 11;
	public const int MAX_PASSWORD = 128;
	public const int MAX_USER = 253;

	/** @param Closure(int):string $random returns that many random bytes; tests supply fixed ones */
	public function __construct(private RadiusTransport $transport, private ?Closure $random = null) {}

	/**
	 * @param array<string,string> $nas NAS-Identifier and NAS-IP-Address to send (`identifier`, `ip`), either may be absent
	 * @throws RadiusFailure when no valid answer arrives or the protocol is not supported
	 */
	public function authenticate(AuthServer $server, string $username, string $password, array $nas = []): RadiusReply {
		$protocol = $server->text('radius_protocol', 'PAP');
		if (!in_array($protocol, ['PAP', 'CHAP_MD5'], true)) {
			throw new RadiusFailure('The ' . $protocol . ' protocol is not supported yet. Choose PAP or MD5-CHAP.');
		}
		if ($username === '' || strlen($username) > self::MAX_USER || strlen($password) > self::MAX_PASSWORD) {
			throw new RadiusFailure('The user name or password is outside the lengths RADIUS allows.');
		}
		$secret = $server->text('radius_secret');
		if ($secret === '') throw new RadiusFailure('The shared secret is not set.');
		$port = $server->number('radius_auth_port', 1812);
		$request = $this->request($server, $protocol, $username, $password, $secret, $nas);
		$answer = $this->transport->exchange($server->host(), $port, $request['packet'], min(120, $server->number('radius_timeout', 5)));
		if ($answer === null) throw new RadiusFailure('The RADIUS server did not answer in time.');
		return $this->interpret($answer, $request['id'], $request['authenticator'], $secret);
	}

	/** @return array{packet:string,id:int,authenticator:string} */
	private function request(AuthServer $server, string $protocol, string $username, string $password, string $secret, array $nas): array {
		$id = ord($this->bytes(1));
		$authenticator = $this->bytes(16);
		$attributes = self::attribute(1, $username);
		if ($protocol === 'PAP') {
			$padded = str_pad($password, max(16, (int)(ceil(strlen($password) / 16) * 16)), "\0");
			$block = $authenticator;
			$hidden = '';
			foreach (str_split($padded, 16) as $chunk) {
				$block = $chunk ^ md5($secret . $block, true);
				$hidden .= $block;
			}
			$attributes .= self::attribute(2, $hidden);
		} else {
			$challenge = $this->bytes(16);
			$chapId = $this->bytes(1);
			$attributes .= self::attribute(3, $chapId . md5($chapId . $password . $challenge, true)) . self::attribute(60, $challenge);
		}
		if (isset($nas['ip']) && filter_var($nas['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
			$attributes .= self::attribute(4, (string)inet_pton($nas['ip']));
		}
		if (isset($nas['identifier']) && $nas['identifier'] !== '') $attributes .= self::attribute(32, substr($nas['identifier'], 0, 253));
		// The OpenVPN server also sends NAS-Port (its port), NAS-Port-Type Virtual and Calling-Station-Id, as the pinned auth-user script.
		if (isset($nas['port']) && preg_match('/\A[0-9]{1,5}\z/', $nas['port']) === 1) $attributes .= self::attribute(5, pack('N', (int)$nas['port']));
		if (isset($nas['port_type']) && preg_match('/\A[0-9]{1,3}\z/', $nas['port_type']) === 1) $attributes .= self::attribute(61, pack('N', (int)$nas['port_type']));
		if (isset($nas['calling_station']) && $nas['calling_station'] !== '') $attributes .= self::attribute(31, substr($nas['calling_station'], 0, 253));
		// The captive portal also names the client address and the firewall's own station (Framed-IP-Address, Called-Station-Id).
		if (isset($nas['called_station']) && $nas['called_station'] !== '') $attributes .= self::attribute(30, substr($nas['called_station'], 0, 253));
		if (isset($nas['framed_ip']) && filter_var($nas['framed_ip'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
			$attributes .= self::attribute(8, (string)inet_pton($nas['framed_ip']));
		}
		$sign = !$server->flag('disable_radius_msg_auth');
		if ($sign) $attributes .= self::attribute(80, str_repeat("\0", 16));
		$packet = pack('CCn', self::ACCESS_REQUEST, $id, 20 + strlen($attributes)) . $authenticator . $attributes;
		if ($sign) {
			$packet = substr($packet, 0, -16) . hash_hmac('md5', $packet, $secret, true);
		}
		return ['packet' => $packet, 'id' => $id, 'authenticator' => $authenticator];
	}

	private function interpret(string $answer, int $id, string $requestAuthenticator, string $secret): RadiusReply {
		if (strlen($answer) < 20) throw new RadiusFailure('The RADIUS answer is too short.');
		$header = unpack('Ccode/Cid/nlength', $answer);
		$length = $header['length'];
		if ($header['id'] !== $id || $length < 20 || $length > strlen($answer) || $length > 4096) throw new RadiusFailure('The RADIUS answer does not match the request.');
		$answer = substr($answer, 0, $length);
		$expected = md5(substr($answer, 0, 4) . $requestAuthenticator . substr($answer, 20) . $secret, true);
		if (!hash_equals($expected, substr($answer, 4, 16))) throw new RadiusFailure('The RADIUS answer was not signed with this shared secret.');
		$classes = [];
		$reply = [];
		$raw = [];
		$offset = 20;
		while ($offset + 2 <= $length) {
			$type = ord($answer[$offset]);
			$size = ord($answer[$offset + 1]);
			if ($size < 2 || $offset + $size > $length) throw new RadiusFailure('The RADIUS answer is malformed.');
			$value = substr($answer, $offset + 2, $size - 2);
			$raw[] = [$type, $value];
			if ($type === 25) $classes[] = $value;
			if (($type === 8 || $type === 9) && strlen($value) === 4) $reply[$type === 8 ? 'framed_ip' : 'framed_mask'] = (string)inet_ntop($value);
			// Cisco-AVPair: Vendor-Specific (26), vendor 9, vendor type 1, one "name=value" string.
			if ($type === 26 && strlen($value) > 6 && unpack('N', substr($value, 0, 4))[1] === 9 && ord($value[4]) === 1
				&& ord($value[5]) === strlen($value) - 4) $reply['ciscoavpair'][] = substr($value, 6);
			if ($type === 80) {
				$copy = substr($answer, 0, 4) . $requestAuthenticator . substr($answer, 20, $offset + 2 - 20) . str_repeat("\0", 16) . substr($answer, $offset + $size);
				if (strlen($value) !== 16 || !hash_equals(hash_hmac('md5', $copy, $secret, true), $value)) {
					throw new RadiusFailure('The RADIUS message authenticator is wrong.');
				}
			}
			$offset += $size;
		}
		return match ($header['code']) {
			self::ACCESS_ACCEPT => new RadiusReply(true, $classes, $reply, $raw),
			self::ACCESS_REJECT => new RadiusReply(false, [], [], $raw),
			self::ACCESS_CHALLENGE => throw new RadiusFailure('The server asked for a second factor (Access-Challenge), which is not supported.'),
			default => throw new RadiusFailure('The RADIUS answer has an unexpected type.'),
		};
	}

	private static function attribute(int $type, string $value): string {
		return chr($type) . chr(2 + strlen($value)) . $value;
	}

	private function bytes(int $count): string {
		$bytes = $this->random === null ? random_bytes($count) : ($this->random)($count);
		return substr(str_pad($bytes, $count, "\x01"), 0, $count);
	}
}
