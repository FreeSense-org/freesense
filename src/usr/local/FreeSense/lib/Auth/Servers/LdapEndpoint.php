<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Servers;

/** Where and how to reach one directory. The CA is the PEM of the authority that must have signed the server certificate. */
final readonly class LdapEndpoint {
	public function __construct(public string $host, public int $port, public bool $tls, public bool $startTls, public int $version,
		public int $timeout, public ?string $caPem = null) {}

	public static function of(AuthServer $server, ?string $caPem): self {
		$type = $server->text('ldap_urltype', 'Standard TCP');
		return new self($server->host(), $server->number('ldap_port', AuthServers::URL_TYPES[$type] ?? 389), str_contains($type, 'SSL'),
			str_contains($type, 'STARTTLS'), $server->number('ldap_protver', 3), min(300, $server->number('ldap_timeout', 25)), $caPem);
	}

	public function uri(): string {
		$host = str_contains($this->host, ':') ? '[' . $this->host . ']' : $this->host;
		return ($this->tls ? 'ldaps' : 'ldap') . '://' . $host . ':' . $this->port;
	}
}
