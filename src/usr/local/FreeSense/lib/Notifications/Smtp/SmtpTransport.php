<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Smtp;

/** Opens connections to mail servers. The real one uses stream sockets; tests supply an in-memory server. */
interface SmtpTransport {
	/**
	 * @param SmtpSecurity $security Ssl starts TLS before the first byte; None and Starttls open a plain connection
	 * @param bool $verify check the certificate chain and the host name (also for a later STARTTLS upgrade)
	 * @throws SmtpFailure when the server cannot be reached or its certificate is refused
	 */
	public function open(string $host, int $port, SmtpSecurity $security, bool $verify, int $timeoutSeconds): SmtpConnection;
}
