<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Smtp;

use FreeSense\Notifications\Redactor;

/** A mail server connection over a PHP stream with a read timeout and a bounded line length. */
final class StreamSmtpConnection implements SmtpConnection {
	private const int MAX_LINE = 2048;

	/** @param resource $stream */
	public function __construct(private $stream, private readonly int $timeout, private readonly bool $verify) {}

	public function readLine(): string {
		$line = fgets($this->stream, self::MAX_LINE + 2);
		if ($line === false) {
			$timedOut = stream_get_meta_data($this->stream)['timed_out'] ?? false;
			throw new SmtpFailure($timedOut ? "The mail server did not answer within {$this->timeout} seconds." : 'The mail server closed the connection.', true);
		}
		if (!str_ends_with($line, "\n")) {
			throw new SmtpFailure('The mail server sent a line that is too long.', true);
		}
		return rtrim($line, "\r\n");
	}

	public function write(string $data): void {
		for ($offset = 0, $length = strlen($data); $offset < $length;) {
			$written = @fwrite($this->stream, substr($data, $offset, 8192));
			if ($written === false || $written === 0) {
				throw new SmtpFailure('The connection to the mail server was lost while sending.', true);
			}
			$offset += $written;
		}
	}

	public function upgrade(): void {
		// Bytes the server sent after its STARTTLS answer belong to the plain session and must not be read as TLS-protected.
		if ((stream_get_meta_data($this->stream)['unread_bytes'] ?? 0) > 0) {
			throw new SmtpFailure('The mail server sent data before the TLS handshake, so the connection was dropped.');
		}
		$last = '';
		set_error_handler(static function (int $level, string $message) use (&$last): bool {
			$last = $message;
			return true;
		});
		try {
			$done = stream_socket_enable_crypto($this->stream, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
		} finally {
			restore_error_handler();
		}
		if ($done !== true) {
			$why = (new Redactor())->clean($last, 140);
			throw new SmtpFailure('TLS could not be started with the mail server' . ($this->verify ? ' (the certificate or host name may not be valid)' : '')
				. ($why === '' ? '.' : ": $why."));
		}
	}

	public function close(): void {
		if (is_resource($this->stream)) {
			fclose($this->stream);
		}
	}
}
