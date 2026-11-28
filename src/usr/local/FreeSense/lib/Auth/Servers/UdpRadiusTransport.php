<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Servers;

/** One UDP datagram out, one in, with the configured timeout. */
final readonly class UdpRadiusTransport implements RadiusTransport {
	public function exchange(string $host, int $port, string $packet, int $timeout): ?string {
		$address = 'udp://' . (str_contains($host, ':') ? '[' . $host . ']' : $host) . ':' . $port;
		$socket = @stream_socket_client($address, $code, $message, min(30, max(1, $timeout)));
		if ($socket === false) throw new RadiusFailure('The RADIUS server address cannot be used.');
		try {
			stream_set_timeout($socket, max(1, min(120, $timeout)));
			if (@fwrite($socket, $packet) !== strlen($packet)) throw new RadiusFailure('The RADIUS request could not be sent.');
			$answer = @fread($socket, 4096);
			return $answer === false || $answer === '' ? null : $answer;
		} finally {
			fclose($socket);
		}
	}
}
