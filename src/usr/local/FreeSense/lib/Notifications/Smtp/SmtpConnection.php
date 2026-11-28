<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Smtp;

/** One open connection to a mail server: a line reader and writer that can switch to TLS. */
interface SmtpConnection {
	/**
	 * One reply line without its line ending.
	 * @throws SmtpFailure on timeout, a closed connection or a line longer than the protocol allows
	 */
	public function readLine(): string;

	/** @throws SmtpFailure */
	public function write(string $data): void;

	/**
	 * Start TLS on the open connection (after STARTTLS). Refuses when the server has already sent bytes that were not read.
	 * @throws SmtpFailure
	 */
	public function upgrade(): void;

	public function close(): void;
}
