<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Aliases;

use FreeSense\Network\IpLiteral;

/* Static address aliases are local literals and explicitly named references. */
final class AddressAliases {
	public const int MAX_ALIASES = 512;
	public const int MAX_MEMBERS = 5000;
	public const int MAX_RESOLVED_MEMBERS = AliasGraph::MAX_RESOLVED_MEMBERS;

	public static function validName(string $name): bool {
		return AliasGraph::validName($name);
	}

	public static function canonicalLiteral(string $value): ?string {
		$literal = IpLiteral::parse($value);
		if ($literal === null || ($literal->prefix !== null && !$literal->isNetwork())) {
			return null;
		}
		$host = inet_ntop(inet_pton(explode('/', $value, 2)[0]));
		$width = $literal->version() === 4 ? 32 : 128;
		return $literal->prefix === null || $literal->prefix === $width ? $host : $host . '/' . $literal->prefix;
	}

	/** DNS members use an absolute multi-label name. Numeric selectors and @ references retain their own grammar. */
	public static function hostname(string $value): ?string {
		$name = strtolower(rtrim($value, '.'));
		if (!str_contains($name,'.') || !preg_match('/[a-z]/', $name) || !\FreeSense\Validation\TextFormat::Hostname->accepts($value)) return null;
		return $name;
	}

	public static function validMember(string $member): bool {
		return str_starts_with($member, '@') ? self::validName(substr($member, 1)) : (self::canonicalLiteral($member) !== null || self::hostname($member) !== null);
	}

}
