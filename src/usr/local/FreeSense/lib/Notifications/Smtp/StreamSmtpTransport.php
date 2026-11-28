<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Smtp;

use FreeSense\Notifications\Redactor;

/** Opens SMTP connections with PHP stream sockets. Certificate checks cover the chain and the host name unless switched off. */
final readonly class StreamSmtpTransport implements SmtpTransport {
	public function open(string $host, int $port, SmtpSecurity $security, bool $verify, int $timeoutSeconds): SmtpConnection {
		$context = stream_context_create(['ssl' => ['verify_peer' => $verify, 'verify_peer_name' => $verify, 'peer_name' => $host,
			'SNI_enabled' => true, 'SNI_server_name' => $host, 'allow_self_signed' => !$verify, 'disable_compression' => true]]);
		$remote = ($security === SmtpSecurity::Ssl ? 'ssl' : 'tcp') . '://' . (str_contains($host, ':') ? '[' . trim($host, '[]') . ']' : $host) . ':' . $port;
		$code = 0;
		$text = '';
		$stream = @stream_socket_client($remote, $code, $text, $timeoutSeconds, STREAM_CLIENT_CONNECT, $context);
		if ($stream === false) {
			$why = (new Redactor())->clean($text, 140);
			throw new SmtpFailure('Could not connect to the mail server' . ($why === '' ? '.' : " ($why)."), true);
		}
		stream_set_timeout($stream, $timeoutSeconds);
		stream_set_blocking($stream, true);
		return new StreamSmtpConnection($stream, $timeoutSeconds, $verify);
	}
}
