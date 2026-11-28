<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Servers;

use InvalidArgumentException;

/**
 * One configured authentication server as the pinned `system/authserver` element holds it: plain text children, and the
 * empty-element flags `ldap_utf8`, `ldap_nostrip_at` and so on. The values are text; `flag` reads the pinned flag semantics.
 * The bind password and the RADIUS shared secret are read by the clients that need them and never leave through `masked`.
 */
final readonly class AuthServer {
	public const array SECRETS = ['ldap_bindpw', 'radius_secret'];
	public const array FLAGS = ['ldap_utf8', 'ldap_nostrip_at', 'ldap_allow_unauthenticated', 'ldap_rfc2307', 'ldap_rfc2307_userdn',
		'ldap_rfc2307_basedn_groups', 'disable_radius_msg_auth', 'ldap_extended_enabled'];

	/** @param array<string,string> $values */
	public function __construct(public array $values) {
		foreach (['refid', 'name', 'type', 'host'] as $required) {
			if (!isset($values[$required])) throw new InvalidArgumentException('An authentication server needs a ' . $required . '.');
		}
		if (!in_array($values['type'], AuthServers::TYPES, true)) throw new InvalidArgumentException('Unknown authentication server type.');
	}

	public function refid(): string {
		return $this->values['refid'];
	}

	public function name(): string {
		return $this->values['name'];
	}

	public function type(): string {
		return $this->values['type'];
	}

	public function host(): string {
		return $this->values['host'];
	}

	public function text(string $key, string $default = ''): string {
		return $this->values[$key] ?? $default;
	}

	public function number(string $key, int $default): int {
		$text = $this->values[$key] ?? '';
		return preg_match('/\A[1-9][0-9]{0,8}\z/', $text) === 1 ? (int)$text : $default;
	}

	/** An empty element or any text but false/no/off/0 is on; an absent element is off. */
	public function flag(string $key): bool {
		return isset($this->values[$key]) && !in_array(strtolower(trim($this->values[$key])), ['false', 'no', 'off', 'disabled', '0'], true);
	}

	/** @return array<string,string|bool|int> the stored values for a page: secrets are replaced by whether they are set */
	public function masked(): array {
		$view = [];
		foreach ($this->values as $key => $value) {
			if (in_array($key, self::SECRETS, true)) {
				$view[$key . '_set'] = $value !== '';
			} elseif (in_array($key, self::FLAGS, true)) {
				$view[$key] = $this->flag($key);
			} else {
				$view[$key] = $value;
			}
		}
		foreach (self::FLAGS as $flag) {
			$view[$flag] ??= false;
		}
		return $view;
	}
}
