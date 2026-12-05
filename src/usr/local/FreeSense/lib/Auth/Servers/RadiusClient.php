<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Servers;

use Closure;

/**
 * RADIUS Access-Request over an injectable transport (RFC 2865, Message-Authenticator per RFC 3579). It sends PAP or CHAP-MD5,
 * checks that the answer carries the right Response Authenticator for the shared secret (so a wrong secret or a spoofed answer is
 * never taken for a reject), and reads the Class attributes. MS-CHAPv1 and v2 are carried out by {@see MsChap} (Microsoft
 * vendor attributes, RFC 2548); for v2 an Access-Accept must carry the server's proof (MS-CHAP2-Success), checked against the
 * password. An Access-Challenge is returned as a reply with its State and prompt, to be answered by the next call with that State
 * (RFC 2865 section 4.4). The shared secret and the password never appear in a message.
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
	public function authenticate(AuthServer $server, string $username, string $password, array $nas = [], ?string $state = null): RadiusReply {
		$protocol = $server->text('radius_protocol', 'PAP');
		if (!in_array($protocol, ['PAP', 'CHAP_MD5', 'MSCHAPv1', 'MSCHAPv2'], true)) {
			throw new RadiusFailure('The ' . $protocol . ' protocol is not supported. Choose PAP, MD5-CHAP or MS-CHAP.');
		}
		if ($username === '' || strlen($username) > self::MAX_USER || strlen($password) > self::MAX_PASSWORD) {
			throw new RadiusFailure('The user name or password is outside the lengths RADIUS allows.');
		}
		$secret = $server->text('radius_secret');
		if ($secret === '') throw new RadiusFailure('The shared secret is not set.');
		$port = $server->number('radius_auth_port', 1812);
		// An answer to a challenge is typed text, whatever protocol proved the password: it always travels as User-Password.
		$request = $this->request($server, $state === null ? $protocol : 'PAP', $username, $password, $secret, $nas, $state);
		$answer = $this->transport->exchange($server->host(), $port, $request['packet'], min(120, $server->number('radius_timeout', 5)));
		if ($answer === null) throw new RadiusFailure('The RADIUS server did not answer in time.');
		$reply = $this->interpret($answer, $request['id'], $request['authenticator'], $secret, !$server->flag('disable_radius_msg_auth'));
		if ($reply->accepted && $request['proof'] !== null) ($request['proof'])($reply);
		return $reply;
	}

	/** @return array{packet:string,id:int,authenticator:string,proof:?Closure(RadiusReply):void} */
	private function request(AuthServer $server, string $protocol, string $username, string $password, string $secret, array $nas, ?string $state = null): array {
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
		} elseif ($protocol === 'CHAP_MD5') {
			$challenge = $this->bytes(16);
			$chapId = $this->bytes(1);
			$attributes .= self::attribute(3, $chapId . md5($chapId . $password . $challenge, true)) . self::attribute(60, $challenge);
		} else {
			$challenge = $this->bytes($protocol === 'MSCHAPv1' ? 8 : 16);
			$ident = $this->bytes(1);
			if ($protocol === 'MSCHAPv1') {
				// MS-CHAP-Challenge (11) and MS-CHAP-Response (1): ident, flags (use the NT response), 24 bytes of LM response, 24 of NT response.
				$nt = MsChap::challengeResponse($challenge, MsChap::ntPasswordHash($password));
				$attributes .= self::microsoft(11, $challenge) . self::microsoft(1, $ident . "\x01" . str_repeat("\0", 24) . $nt);
			} else {
				// MS-CHAP2-Response (25): ident, flags, 16-byte peer challenge, 8 reserved bytes, 24-byte NT response.
				$peer = $this->bytes(16);
				$nt = MsChap::ntResponseV2($challenge, $peer, $username, $password);
				$attributes .= self::microsoft(11, $challenge) . self::microsoft(25, $ident . "\0" . $peer . str_repeat("\0", 8) . $nt);
				$proof = static function (RadiusReply $reply) use ($password, $nt, $peer, $challenge, $username, $ident): void {
					foreach ($reply->raw as [$type, $value]) {
						// MS-CHAP2-Success (Vendor-Specific 26, vendor 311, type 26): ident byte then "S=" and 40 hex digits.
						if ($type !== 26 || strlen($value) < 8 || unpack('N', substr($value, 0, 4))[1] !== 311 || ord($value[4]) !== 26) continue;
						if (ord($value[5]) !== strlen($value) - 4 || $value[6] !== $ident || !hash_equals(MsChap::authenticatorResponse($password, $nt, $peer, $challenge, $username), substr($value, 7, 42))) {
							throw new RadiusFailure('The RADIUS server did not prove that it knows the password.');
						}
						return;
					}
					throw new RadiusFailure('The RADIUS server did not prove that it knows the password.');
				};
			}
		}
		if ($state !== null) $attributes .= self::attribute(24, substr($state, 0, 253));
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
		return ['packet' => $packet, 'id' => $id, 'authenticator' => $authenticator, 'proof' => $proof ?? null];
	}

	private function interpret(string $answer, int $id, string $requestAuthenticator, string $secret, bool $requireMac): RadiusReply {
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
		$state = null;
		$prompt = '';
		$offset = 20;
		$hasMac = false;
		while ($offset + 2 <= $length) {
			$type = ord($answer[$offset]);
			$size = ord($answer[$offset + 1]);
			if ($size < 2 || $offset + $size > $length) throw new RadiusFailure('The RADIUS answer is malformed.');
			$value = substr($answer, $offset + 2, $size - 2);
			$raw[] = [$type, $value];
			if ($type === 25) $classes[] = $value;
			if ($type === 24) $state = $value;
			if ($type === 18) $prompt .= $value;
			if (($type === 8 || $type === 9) && strlen($value) === 4) $reply[$type === 8 ? 'framed_ip' : 'framed_mask'] = (string)inet_ntop($value);
			// Cisco-AVPair: Vendor-Specific (26), vendor 9, vendor type 1, one "name=value" string.
			if ($type === 26 && strlen($value) > 6 && unpack('N', substr($value, 0, 4))[1] === 9 && ord($value[4]) === 1
				&& ord($value[5]) === strlen($value) - 4) $reply['ciscoavpair'][] = substr($value, 6);
			if ($type === 80) {
				if ($hasMac) throw new RadiusFailure('The RADIUS answer is malformed.');
				$hasMac = true;
				$copy = substr($answer, 0, 4) . $requestAuthenticator . substr($answer, 20, $offset + 2 - 20) . str_repeat("\0", 16) . substr($answer, $offset + $size);
				if (strlen($value) !== 16 || !hash_equals(hash_hmac('md5', $copy, $secret, true), $value)) {
					throw new RadiusFailure('The RADIUS message authenticator is wrong.');
				}
			}
			$offset += $size;
		}
		if ($offset !== $length) throw new RadiusFailure('The RADIUS answer is malformed.');
		if ($requireMac && !$hasMac) throw new RadiusFailure('The RADIUS message authenticator is wrong.');
		return match ($header['code']) {
			self::ACCESS_ACCEPT => new RadiusReply(true, $classes, $reply, $raw),
			self::ACCESS_REJECT => new RadiusReply(false, [], [], $raw),
			self::ACCESS_CHALLENGE => $state === null ? throw new RadiusFailure('The RADIUS challenge carries no State.')
				: new RadiusReply(false, [], [], $raw, ['state' => $state, 'prompt' => self::prompt($prompt)]),
			default => throw new RadiusFailure('The RADIUS answer has an unexpected type.'),
		};
	}

	/** The server's question as text safe to show: printable characters only, at most 200 bytes. */
	private static function prompt(string $text): string {
		$clean = trim(preg_replace('/[^\x20-\x7E]/', ' ', $text) ?? '');
		return substr($clean, 0, 200);
	}

	/** A Microsoft vendor-specific attribute (Vendor-Specific 26, vendor 311). */
	private static function microsoft(int $type, string $value): string {
		return self::attribute(26, pack('N', 311) . chr($type) . chr(2 + strlen($value)) . $value);
	}

	private static function attribute(int $type, string $value): string {
		return chr($type) . chr(2 + strlen($value)) . $value;
	}

	private function bytes(int $count): string {
		$bytes = $this->random === null ? random_bytes($count) : ($this->random)($count);
		return substr(str_pad($bytes, $count, "\x01"), 0, $count);
	}
}
