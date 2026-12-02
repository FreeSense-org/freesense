<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

/**
 * HTTPS over a PHP stream to the other node. The certificate is checked in one of three ways: pinned (only the certificate with
 * the saved SHA-256 fingerprint, a self-signed one included), against the trusted authorities (chain and address), or, only when the
 * operator switched checking off, not at all. The answer is read up to a size limit within a deadline. Redirects are never followed.
 */
final readonly class StreamHaPeerTransport implements HaPeerTransport {
	public const int MAX_ANSWER = 1048576;
	public const int TIMEOUT = 15;
	/** The other node applies what it receives before it answers; its listener gives a command two minutes. */
	public const int ANSWER_TIMEOUT = 125;

	public function send(HaPeerTarget $target, string $method, string $path, array $headers, string $body): HaPeerResponse {
		$checked = $target->pin === '' && !$target->insecure;
		$ssl = ['verify_peer' => $checked, 'verify_peer_name' => $checked, 'allow_self_signed' => false, 'capture_peer_cert' => true,
			'SNI_enabled' => true, 'SNI_server_name' => $target->address, 'peer_name' => $target->address, 'disable_compression' => true];
		$bundle = null;
		if ($checked && $target->caPem !== '') {
			$bundle = $this->bundle($target->caPem);
			if ($bundle !== null) {
				$ssl['cafile'] = $bundle;
			}
		}
		try {
			$code = 0;
			$text = '';
			$remote = 'ssl://' . (str_contains($target->address, ':') ? '[' . $target->address . ']' : $target->address) . ':' . $target->port;
			$stream = @stream_socket_client($remote, $code, $text, self::TIMEOUT, STREAM_CLIENT_CONNECT, stream_context_create(['ssl' => $ssl]));
			if ($stream === false) {
				throw self::connectFailure($checked, $code, $text);
			}
			try {
				$fingerprint = $this->fingerprint($stream);
				if ($target->pin !== '' && !hash_equals($target->pin, $fingerprint)) {
					throw new HaPeerFailure('pin_mismatch', 'The certificate of the other firewall does not match the saved fingerprint.', $fingerprint);
				}
				stream_set_timeout($stream, self::ANSWER_TIMEOUT);
				$lines = ["$method $path HTTP/1.0", 'Host: ' . $target->authority(), 'User-Agent: FreeSense-HA', 'Accept: application/json', 'Connection: close'];
				foreach ($headers as $name => $value) {
					if (preg_match('/[\r\n]/', $name . $value) === 1) {
						throw new HaPeerFailure('bad_request', 'The request could not be built.');
					}
					$lines[] = $name . ': ' . $value;
				}
				$lines[] = 'Content-Length: ' . strlen($body);
				$data = implode("\r\n", $lines) . "\r\n\r\n" . $body;
				for ($offset = 0; $offset < strlen($data);) {
					$written = @fwrite($stream, substr($data, $offset, 16384));
					if ($written === false || $written === 0) {
						throw new HaPeerFailure('connection_lost', 'The connection to the other firewall was lost while sending.', $fingerprint);
					}
					$offset += $written;
				}
				$deadline = microtime(true) + self::ANSWER_TIMEOUT;
				$answer = '';
				while (!feof($stream) && strlen($answer) <= self::MAX_ANSWER && microtime(true) < $deadline) {
					$chunk = fread($stream, 8192);
					if ($chunk === false || ($chunk === '' && (stream_get_meta_data($stream)['timed_out'] ?? false))) {
						break;
					}
					$answer .= $chunk;
				}
				if (strlen($answer) > self::MAX_ANSWER) {
					throw new HaPeerFailure('bad_answer', 'The answer of the other firewall is too large.', $fingerprint);
				}
				return HaPeerResponse::parse($answer, $fingerprint);
			} finally {
				fclose($stream);
			}
		} finally {
			if ($bundle !== null) {
				@unlink($bundle);
			}
		}
	}

	/**
	 * Why no connection came about. A socket or name error leaves a code or a text; a refused certificate leaves neither.
	 */
	public static function connectFailure(bool $checked, int $code, string $text): HaPeerFailure {
		if ($checked && $code === 0 && !str_contains($text, 'getaddrinfo')) {
			return new HaPeerFailure('certificate', 'The certificate of the other firewall was not accepted. Save its fingerprint, or install a trusted certificate there.');
		}
		return new HaPeerFailure('unreachable', 'Could not reach the other firewall. Check the address, the rules, and that its API answers on that interface.');
	}

	/** @param resource $stream */
	private function fingerprint($stream): string {
		$certificate = stream_context_get_params($stream)['options']['ssl']['peer_certificate'] ?? null;
		$digest = $certificate === null ? false : openssl_x509_fingerprint($certificate, 'sha256');
		return is_string($digest) ? strtolower($digest) : '';
	}

	/** The system authorities plus the extra ones, in a private temporary file for the length of the exchange. */
	private function bundle(string $extra): ?string {
		$system = '';
		foreach (['/etc/ssl/cert.pem', '/usr/local/share/certs/ca-root-nss.crt'] as $file) {
			if (is_readable($file)) {
				$system = (string)file_get_contents($file, false, null, 0, 1048576);
				break;
			}
		}
		$path = tempnam(sys_get_temp_dir(), 'fsha');
		if ($path === false) {
			return null;
		}
		chmod($path, 0600);
		return file_put_contents($path, $system . "\n" . $extra . "\n") === false ? null : $path;
	}
}
