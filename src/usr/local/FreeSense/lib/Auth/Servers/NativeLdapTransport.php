<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Servers;

/**
 * The directory transport over the PHP `ldap` extension (the php86-ldap package). Without the extension every open fails with
 * a clear message instead of an error. Peer verification is always required for the secure transports; the authority chosen on
 * the server record is written to a private temporary file for the length of the connection and removed on close.
 */
final readonly class NativeLdapTransport implements LdapTransport {
	public static function available(): bool {
		return extension_loaded('ldap') && function_exists('ldap_connect');
	}

	public function open(LdapEndpoint $endpoint): LdapConnection {
		if (!self::available()) {
			throw new LdapFailure(LdapFailure::UNAVAILABLE, 'The PHP ldap extension is not installed on this system.');
		}
		$caFile = null;
		if (($endpoint->tls || $endpoint->startTls) && $endpoint->caPem !== null) {
			$caFile = tempnam(sys_get_temp_dir(), 'fs-ldap-ca-');
			if ($caFile === false || file_put_contents($caFile, $endpoint->caPem) === false || !chmod($caFile, 0600)) {
				if ($caFile !== false) @unlink($caFile);
				throw new LdapFailure(LdapFailure::TLS, 'The certificate authority could not be prepared.');
			}
		}
		try {
			if ($endpoint->tls || $endpoint->startTls) {
				@ldap_set_option(null, LDAP_OPT_X_TLS_REQUIRE_CERT, LDAP_OPT_X_TLS_DEMAND);
				if ($caFile !== null) @ldap_set_option(null, LDAP_OPT_X_TLS_CACERTFILE, $caFile);
			}
			$link = @ldap_connect($endpoint->uri());
			if ($link === false) throw new LdapFailure(LdapFailure::CONNECT, 'The server address is not usable.');
			@ldap_set_option($link, LDAP_OPT_REFERRALS, 0);
			@ldap_set_option($link, LDAP_OPT_PROTOCOL_VERSION, $endpoint->version);
			@ldap_set_option($link, LDAP_OPT_NETWORK_TIMEOUT, $endpoint->timeout);
			@ldap_set_option($link, LDAP_OPT_TIMELIMIT, $endpoint->timeout);
			if ($endpoint->startTls && !@ldap_start_tls($link)) {
				throw new LdapFailure(LdapFailure::TLS, 'The secure channel (STARTTLS) could not be set up. Check the certificate authority and the host name.');
			}
		} catch (LdapFailure $failure) {
			if ($caFile !== null) @unlink($caFile);
			throw $failure;
		}
		return new class($link, $caFile) implements LdapConnection {
			private bool $open = true;

			public function __construct(private readonly \LDAP\Connection $link, private readonly ?string $caFile) {}

			public function bind(?string $dn, ?string $password): bool {
				return @ldap_bind($this->link, $dn, $password);
			}

			public function search(string $base, string $filter, array $attributes, string $scope, int $limit): array {
				$result = match ($scope) {
					'base' => @ldap_read($this->link, $base, $filter, $attributes, 0, $limit),
					'one' => @ldap_list($this->link, $base, $filter, $attributes, 0, $limit),
					default => @ldap_search($this->link, $base, $filter, $attributes, 0, $limit),
				};
				if ($result === false) {
					// A missing base or a size limit is an empty answer; anything else is a failure of the search.
					$code = ldap_errno($this->link);
					if (in_array($code, [32, 4], true)) return [];
					throw new LdapFailure(LdapFailure::SEARCH, 'The directory search failed.');
				}
				$entries = @ldap_get_entries($this->link, $result) ?: ['count' => 0];
				$found = [];
				for ($i = 0; $i < (int)$entries['count']; $i++) {
					$attributesOut = [];
					foreach ($entries[$i] as $name => $values) {
						if (!is_string($name) || !is_array($values) || !isset($values['count'])) continue;
						$list = [];
						for ($v = 0; $v < (int)$values['count']; $v++) $list[] = (string)$values[$v];
						$attributesOut[strtolower($name)] = $list;
					}
					$found[] = ['dn' => (string)$entries[$i]['dn'], 'attributes' => $attributesOut];
				}
				return $found;
			}

			public function close(): void {
				if (!$this->open) return;
				$this->open = false;
				@ldap_unbind($this->link);
				if ($this->caFile !== null) @unlink($this->caFile);
			}
		};
	}
}
