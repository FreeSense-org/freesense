<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Net;

/** cURL transport: only http and https, bound to the chosen source address, with a bounded answer and a hard timeout. */
final readonly class CurlHttpClient implements HttpClient {
	private const int MAX_BODY = 1048576;
	private const string AGENT = 'FreeSense-DynamicDNS/2.0';

	public function send(HttpRequest $request, Route $route): HttpResponse {
		$handle = curl_init($request->url);
		$body = '';
		$headers = '';
		$cookies = [];
		curl_setopt_array($handle, [
			CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
			CURLOPT_REDIR_PROTOCOLS => $request->followRedirects ? CURLPROTO_HTTP | CURLPROTO_HTTPS : 0,
			CURLOPT_FOLLOWLOCATION => $request->followRedirects,
			CURLOPT_MAXREDIRS => 5,
			CURLOPT_USERAGENT => self::AGENT,
			CURLOPT_CONNECTTIMEOUT => 30,
			CURLOPT_TIMEOUT => $route->timeout,
			CURLOPT_SSL_VERIFYPEER => $route->verifyPeer,
			CURLOPT_SSL_VERIFYHOST => $route->verifyPeer ? 2 : 0,
			CURLOPT_FORBID_REUSE => true,
			CURLOPT_CUSTOMREQUEST => $request->method,
			CURLOPT_HEADERFUNCTION => static function ($unused, string $line) use (&$headers, &$cookies): int {
				if (strlen($headers) < self::MAX_BODY) $headers .= $line;
				if (preg_match('/\Aset-cookie:\s*([^;\r\n]+)/i', $line, $match) === 1) $cookies[] = $match[1];
				return strlen($line);
			},
			CURLOPT_WRITEFUNCTION => static function ($unused, string $chunk) use (&$body): int {
				$body .= substr($chunk, 0, max(0, self::MAX_BODY - strlen($body)));
				return strlen($chunk);
			},
		]);
		if ($route->source !== null) curl_setopt($handle, CURLOPT_INTERFACE, $route->source);
		if ($route->family !== null) curl_setopt($handle, CURLOPT_IPRESOLVE, $route->family === 6 ? CURL_IPRESOLVE_V6 : CURL_IPRESOLVE_V4);
		if ($request->headers !== []) {
			curl_setopt($handle, CURLOPT_HTTPHEADER, array_map(static fn(string $name, string $value): string => "$name: $value",
				array_keys($request->headers), $request->headers));
		}
		if ($request->body !== null) curl_setopt($handle, CURLOPT_POSTFIELDS, $request->body);
		if ($request->cookie !== null) curl_setopt($handle, CURLOPT_COOKIE, $request->cookie);
		if ($request->auth !== null) {
			curl_setopt($handle, CURLOPT_HTTPAUTH, CURLAUTH_ANY);
			curl_setopt($handle, CURLOPT_USERPWD, $request->auth[0] . ':' . $request->auth[1]);
		}
		if ($route->proxy !== null) {
			curl_setopt($handle, CURLOPT_PROXY, $route->proxy['url']);
			if ($route->proxy['port'] !== null) curl_setopt($handle, CURLOPT_PROXYPORT, $route->proxy['port']);
			if ($route->proxy['user'] !== '' && $route->proxy['password'] !== '') {
				curl_setopt($handle, CURLOPT_PROXYUSERPWD, rawurlencode($route->proxy['user']) . ':' . rawurlencode($route->proxy['password']));
			}
		}
		$done = curl_exec($handle);
		// The cURL error text can quote the URL, which may carry a token: report the numbered reason only.
		$error = $done === false ? (curl_strerror(curl_errno($handle)) ?? 'Connection failed') : '';
		return new HttpResponse((int)curl_getinfo($handle, CURLINFO_RESPONSE_CODE), $body, $cookies,
			(string)curl_getinfo($handle, CURLINFO_EFFECTIVE_URL), $error, $headers);
	}
}
