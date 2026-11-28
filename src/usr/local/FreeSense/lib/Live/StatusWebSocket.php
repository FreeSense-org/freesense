<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Live;

use FreeSense\Network\IpLiteral;

/** RFC 6455 opening handshake and uncompressed server-push frames for the local status protocol. */
final class StatusWebSocket
{
	public const string PROTOCOL = 'freesense.stats.v1';
	public const string PATH = '/ws/v1/status';

	/** Return [HTTP status, server accept value, private ticket]. */
	public static function opening(string $request, string $origin, int $port): array
	{
		$headers = self::headers($request);
		if ($headers === null) {
			return [400, '', ''];
		}
		$host = $headers['host'] ?? '';
		if (($headers['origin'] ?? '') !== $origin || ($host !== "127.0.0.1:$port" && !($port === 80 && $host === '127.0.0.1'))) {
			return [403, '', ''];
		}
		return self::upgrade($headers);
	}

	/** Normalize one literal appliance authority, including an explicitly spelled default HTTPS port. */
	public static function lanOrigin(string $authority): ?string {
		if (!preg_match('/\A([0-9.]{7,15})(?::([1-9][0-9]{0,4}))?\z/', $authority, $match)
			|| IpLiteral::parse($match[1])?->isIpv4Unicast() !== true) {
			return null;
		}
		$port = (int)($match[2] ?? '443');
		return $port > 65535 ? null : 'https://' . $match[1] . ($port === 443 ? '' : ":$port");
	}

	/** Only the supervised reverse proxy can connect here. The broker independently binds the ticket to this peer and origin. */
	public static function lanOpening(string $request): array {
		$headers = self::headers($request);
		if ($headers === null) {
			return [400, '', '', '', ''];
		}
		$origin = self::lanOrigin($headers['host'] ?? '');
		$claimed = $headers['origin'] ?? '';
		$peer = $headers['x-freesense-live-peer'] ?? '';
		$ip = IpLiteral::parse($peer);
		if ($origin === null || !str_starts_with($claimed, 'https://') || self::lanOrigin(substr($claimed, 8)) !== $origin
			|| $ip?->isIpv4Unicast() !== true || $ip->prefix !== null) {
			return [403, '', '', '', ''];
		}
		return [...self::upgrade($headers), $peer, $origin];
	}

	private static function headers(string $request): ?array {
		$lines = explode("\r\n", $request);
		if (array_shift($lines) !== 'GET ' . self::PATH . ' HTTP/1.1') {
			return null;
		}
		$headers = [];
		foreach ($lines as $line) {
			if (!preg_match('/^([a-zA-Z0-9-]+):[ \t]*([\x20-\x7e\t]*)$/D', $line, $match)) {
				return null;
			}
			$name = strtolower($match[1]);
			if (isset($headers[$name])) {
				return null;
			}
			$headers[$name] = trim($match[2]);
		}
		return $headers;
	}

	private static function upgrade(array $headers): array {
		$key = $headers['sec-websocket-key'] ?? '';
		$decoded = base64_decode($key, true);
		$connection = array_map('trim', explode(',', strtolower($headers['connection'] ?? '')));
		if (!in_array('upgrade', $connection, true) || strtolower($headers['upgrade'] ?? '') !== 'websocket'
			|| !isset($headers['sec-websocket-version']) || !is_string($decoded)
			|| strlen($decoded) !== 16 || base64_encode($decoded) !== $key
			|| isset($headers['transfer-encoding']) || isset($headers['content-length'])) {
			return [400, '', ''];
		}
		if ($headers['sec-websocket-version'] !== '13') {
			return [426, '', ''];
		}
		$protocol = array_map('trim', explode(',', $headers['sec-websocket-protocol'] ?? ''));
		if (count($protocol) !== 2 || $protocol[0] !== self::PROTOCOL || !preg_match('/^ticket\.([A-Za-z0-9_-]{43})$/D', $protocol[1], $ticket)) {
			return [403, '', ''];
		}
		return [101, base64_encode(sha1($key . '258EAFA5-E914-47DA-95CA-C5AB0DC85B11', true)), $ticket[1]];
	}

	public static function frame(int $opcode, string $data): string
	{
		$size = strlen($data);
		$length = $size < 126 ? chr($size) : ($size <= 65535 ? chr(126) . pack('n', $size) : chr(127) . pack('J', $size));
		return chr(0x80 | $opcode) . $length . $data;
	}

	/** Consume one masked client frame. Return the response opcode and data, 0 for a received pong, 1 for a short text message (subscribe request). */
	public static function control(string &$buffer): ?array
	{
		if (strlen($buffer) < 2) {
			return null;
		}
		$first = ord($buffer[0]);
		$opcode = $first & 15;
		$second = ord($buffer[1]);
		$size = $second & 127;
		if (($first & 0x70) !== 0 || ($second & 0x80) === 0 || !in_array($opcode, [1, 2, 8, 9, 10], true)) {
			return [8, pack('n', 1002)];
		}
		if ($opcode === 2 || ($opcode === 1 && ($first & 0x80) === 0)) {
			return [8, pack('n', 1003)];
		}
		if ($opcode === 1 && $size > 125) {
			return [8, pack('n', 1009)];
		}
		if (($first & 0x80) === 0 || $size > 125) {
			return [8, pack('n', 1002)];
		}
		if (strlen($buffer) < 6 + $size) {
			return null;
		}
		$mask = substr($buffer, 2, 4);
		$data = substr($buffer, 6, $size) ^ substr(str_repeat($mask, 32), 0, $size);
		$buffer = substr($buffer, 6 + $size);
		if ($opcode === 1) {
			return preg_match('//u', $data) ? [1, $data] : [8, pack('n', 1007)];
		}
		if ($opcode === 9) {
			return [10, $data];
		}
		if ($opcode === 10) {
			return [0, ''];
		}
		if ($size === 1) {
			return [8, pack('n', 1002)];
		}
		if ($size >= 2) {
			$code = unpack('n', $data)[1];
			if (!in_array($code, [1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014], true)
				&& ($code < 3000 || $code >= 5000)) {
				return [8, pack('n', 1002)];
			}
			if (!preg_match('//u', substr($data, 2))) {
				return [8, pack('n', 1007)];
			}
		}
		return [8, $data];
	}
}
