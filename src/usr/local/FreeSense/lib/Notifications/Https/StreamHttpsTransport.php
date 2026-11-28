<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Https;

use FreeSense\Notifications\Redactor;

/**
 * HTTPS over a PHP stream: it connects to the vetted address, verifies the certificate chain and the host name from
 * the request, writes one POST with Connection: close and reads at most 8 KiB of the answer within a hard deadline.
 */
final readonly class StreamHttpsTransport implements HttpsTransport {
	private const int MAX_RESPONSE = 8192;

	public function post(string $address, HttpsRequest $request, int $timeoutSeconds): HttpsResponse {
		$context = stream_context_create(['ssl' => ['verify_peer' => true, 'verify_peer_name' => true, 'peer_name' => $request->host,
			'SNI_enabled' => true, 'SNI_server_name' => $request->host, 'allow_self_signed' => false, 'disable_compression' => true]]);
		$code = 0;
		$text = '';
		$remote = 'ssl://' . (str_contains($address, ':') ? '[' . $address . ']' : $address) . ':' . $request->port;
		$stream = @stream_socket_client($remote, $code, $text, $timeoutSeconds, STREAM_CLIENT_CONNECT, $context);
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
}
