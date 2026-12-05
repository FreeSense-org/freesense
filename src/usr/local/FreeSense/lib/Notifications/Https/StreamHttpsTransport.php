<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Https;

use Closure;
use FreeSense\Notifications\Redactor;
use FreeSense\System\Misc\ProxySettings;

/**
 * HTTPS over a PHP stream: it connects to the vetted address, verifies the certificate chain and the host name from
 * the request, writes one POST with Connection: close and reads at most 8 KiB of the answer within a hard deadline.
 * With a saved proxy (System > Advanced > Miscellaneous) the connection is a CONNECT tunnel to the same vetted address, so the
 * target and certificate checks are the same with and without a proxy. The proxy is read for each request.
 */
final readonly class StreamHttpsTransport implements HttpsTransport {
	private const int MAX_RESPONSE = 8192;

	/** @param ?Closure():?ProxySettings $proxy */
	public function __construct(private ?Closure $proxy = null) {}

	public function post(string $address, HttpsRequest $request, int $timeoutSeconds): HttpsResponse {
		$context = stream_context_create(['ssl' => ['verify_peer' => true, 'verify_peer_name' => true, 'peer_name' => $request->host,
			'SNI_enabled' => true, 'SNI_server_name' => $request->host, 'allow_self_signed' => false, 'disable_compression' => true]]);
		$code = 0;
		$text = '';
		$target = (str_contains($address, ':') ? '[' . $address . ']' : $address) . ':' . $request->port;
		$proxy = $this->proxy === null ? null : ($this->proxy)();
		if ($proxy === null) {
			$stream = @stream_socket_client('ssl://' . $target, $code, $text, $timeoutSeconds, STREAM_CLIENT_CONNECT, $context);
		} else {
			$stream = @stream_socket_client('tcp://' . (str_contains($proxy->host, ':') ? '[' . $proxy->host . ']' : $proxy->host) . ':' . $proxy->port,
				$code, $text, $timeoutSeconds, STREAM_CLIENT_CONNECT, $context);
			if ($stream !== false) {
				try {
					stream_set_timeout($stream, $timeoutSeconds);
					self::tunnel($stream, $proxy, $target, $request->host);
					if (@stream_socket_enable_crypto($stream, true, STREAM_CRYPTO_METHOD_TLS_CLIENT) !== true) {
						throw new HttpsFailure('The secure connection to ' . $request->host . ' through the proxy could not be set up.', true);
					}
				} catch (HttpsFailure $failure) {
					fclose($stream);
					throw $failure;
				}
			}
		}
		if ($stream === false) {
			$why = (new Redactor())->clean($text, 140);
			throw new HttpsFailure('Could not connect to ' . $request->host . ($why === '' ? '.' : " ($why)."), true);
		}
		try {
			stream_set_timeout($stream, $timeoutSeconds);
			$head = "POST {$request->target} HTTP/1.1\r\nHost: " . $request->host . ($request->port === 443 ? '' : ':' . $request->port)
				. "\r\nUser-Agent: FreeSense\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: "
				. strlen($request->json) . "\r\nConnection: close\r\n\r\n";
			$data = $head . $request->json;
			for ($offset = 0; $offset < strlen($data);) {
				$written = @fwrite($stream, substr($data, $offset, 8192));
				if ($written === false || $written === 0) {
					throw new HttpsFailure('The connection to ' . $request->host . ' was lost while sending.', true);
				}
				$offset += $written;
			}
			$deadline = microtime(true) + $timeoutSeconds * 2;
			$answer = '';
			while (!feof($stream) && strlen($answer) < self::MAX_RESPONSE && microtime(true) < $deadline) {
				$chunk = fread($stream, 2048);
				if ($chunk === false || ($chunk === '' && (stream_get_meta_data($stream)['timed_out'] ?? false))) {
					break;
				}
				$answer .= $chunk;
			}
		} finally {
			fclose($stream);
		}
		if (preg_match('/\AHTTP\/1\.[01] ([1-5][0-9]{2})[ \r]/', $answer, $match) !== 1) {
			throw new HttpsFailure($request->host . ' did not send a valid answer.', true);
		}
		$split = strpos($answer, "\r\n\r\n");
		return new HttpsResponse((int)$match[1], $split === false ? '' : substr($answer, $split + 4));
	}

	/**
	 * Opens the tunnel: one CONNECT to the vetted address, the answer read to the end of its head and nothing past it.
	 * @param resource $stream
	 * @throws HttpsFailure unless the proxy answers with 2xx
	 */
	public static function tunnel($stream, ProxySettings $proxy, string $target, string $host): void {
		$authorization = $proxy->authorization();
		$data = "CONNECT $target HTTP/1.1\r\nHost: $target\r\nUser-Agent: FreeSense\r\n" . ($authorization === null ? '' : "Proxy-Authorization: $authorization\r\n") . "\r\n";
		if (@fwrite($stream, $data) !== strlen($data)) {
			throw new HttpsFailure('The proxy did not accept the connection to ' . $host . '.', true);
		}
		$head = '';
		$deadline = microtime(true) + 20;
		while (!str_contains($head, "\r\n\r\n") && strlen($head) < 4096 && !feof($stream) && microtime(true) < $deadline) {
			$byte = fread($stream, 1);
			if ($byte === false || $byte === '') {
				if (stream_get_meta_data($stream)['timed_out'] ?? false) break;
				continue;
			}
			$head .= $byte;
		}
		if (preg_match('/\AHTTP\/1\.[01] 2[0-9]{2}[ \r]/', $head) !== 1) {
			$denied = preg_match('/\AHTTP\/1\.[01] 407[ \r]/', $head) === 1;
			throw new HttpsFailure($denied ? 'The proxy refused the saved login.' : 'The proxy could not open a connection to ' . $host . '.', true);
		}
	}
}
