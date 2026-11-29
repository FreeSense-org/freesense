<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Portal;

/**
 * The unprivileged side of one portal request: decode the CGI environment and a bounded form body and describe them to the
 * broker. It holds no secrets and reads no configuration.
 */
final class PortalCgi {
	public const int MAX_BODY = 16384;
	private const int MAX_FIELDS = 32;

	/**
	 * @param array<string,string> $server the CGI environment set by the zone's listener
	 * @return ?array<string,mixed> the broker message, or null for a request to refuse
	 */
	public static function message(array $server, string $body): ?array {
		$zone = $server['FS_ZONE'] ?? '';
		$method = $server['REQUEST_METHOD'] ?? '';
		if (preg_match('/\A[a-z_][a-z0-9_]{1,31}\z/D', $zone) !== 1 || !in_array($method, ['GET', 'HEAD', 'POST'], true) || strlen($body) > self::MAX_BODY) {
			return null;
		}
		$https = ($server['HTTPS'] ?? '') === 'on';
		// A page on another site must not post sign-in forms for the client.
		$origin = $server['HTTP_ORIGIN'] ?? '';
		if ($method === 'POST' && $origin !== '' && $origin !== 'null'
			&& $origin !== ($https ? 'https://' : 'http://') . ($server['HTTP_HOST'] ?? '')) {
			return null;
		}
		$post = $method === 'POST' ? self::form($server['CONTENT_TYPE'] ?? '', $body) : [];
		return $post === null ? null : ['zone' => $zone, 'ip' => $server['REMOTE_ADDR'] ?? '', 'method' => $method, 'https' => $https,
			'host' => substr($server['HTTP_HOST'] ?? '', 0, 262), 'uri' => substr($server['REQUEST_URI'] ?? '/', 0, 2048),
			'get' => self::pairs($server['QUERY_STRING'] ?? ''), 'post' => $post];
	}

	/** @return ?array<string,string> */
	private static function form(string $type, string $body): ?array {
		if (str_starts_with(strtolower($type), 'application/x-www-form-urlencoded')) return self::pairs($body);
		// Custom pages written for 1.2 may post multipart forms; only plain fields are read.
		if (preg_match('~\Amultipart/form-data;.*boundary="?([A-Za-z0-9\'()+_,./:=?-]{1,70})"?~i', $type, $match) !== 1) return null;
		$fields = [];
		foreach (array_slice(explode('--' . $match[1], $body), 1, self::MAX_FIELDS) as $part) {
			if (preg_match('/\A\r\nContent-Disposition: form-data; name="([A-Za-z0-9_]{1,32})"\r\n\r\n(.*)\r\n\z/si', $part, $field) === 1) {
				$fields[$field[1]] = $field[2];
			}
		}
		return $fields;
	}

	/** @return array<string,string> plain pairs only; PHP array syntax is not interpreted */
	private static function pairs(string $encoded): array {
		$fields = [];
		foreach (array_slice(explode('&', substr($encoded, 0, self::MAX_BODY)), 0, self::MAX_FIELDS) as $pair) {
			[$name, $value] = array_pad(explode('=', $pair, 2), 2, '');
			$name = urldecode($name);
			$value = urldecode($value);
			if (preg_match('/\A[A-Za-z0-9_]{1,32}\z/D', $name) === 1 && preg_match('//u', $value) === 1) $fields[$name] = $value;
		}
		return $fields;
	}

	/** Ask the broker and render its answer as a CGI response. */
	public static function exchange(?array $message, string $socket = PortalBroker::SOCKET): string {
		if ($message === null) return PortalReply::text('Bad request.', 400)->render();
		$client = @stream_socket_client('unix://' . $socket, $code, $error, 5);
		$unavailable = PortalReply::text('The captive portal is not available. Try again shortly.', 503)->render();
		if ($client === false) return $unavailable;
		stream_set_timeout($client, 130);
		fwrite($client, json_encode($message, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE) . "\n");
		$answer = json_decode((string)stream_get_contents($client, 8388608), true, 8);
		fclose($client);
		$body = is_array($answer) ? base64_decode((string)($answer['body'] ?? ''), true) : false;
		return $body === false || !is_int($answer['status'] ?? null) || !is_array($answer['headers'] ?? null)
			? $unavailable : (new PortalReply($answer['status'], $answer['headers'], $body))->render();
	}
}
