<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Servers;

/** Opens connections to a directory; the native one needs the PHP ldap extension, tests supply a fake. */
interface LdapTransport {
	/** @throws LdapFailure when the server cannot be reached or the secure channel cannot be set up */
	public function open(LdapEndpoint $endpoint): LdapConnection;
}
