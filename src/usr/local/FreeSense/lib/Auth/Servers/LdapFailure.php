<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Servers;

use RuntimeException;

/** The directory could not be reached or refused the service account. The message is safe to show; it never holds a secret. */
final class LdapFailure extends RuntimeException {
	public const string CONNECT = 'connect';
	public const string TLS = 'tls';
	public const string BIND = 'bind';
	public const string SEARCH = 'search';
	public const string UNAVAILABLE = 'unavailable';

	public function __construct(public readonly string $step, string $message) {
		parent::__construct($message);
	}
}
