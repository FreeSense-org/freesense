<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Aliases;

use FreeSense\Network\IpLiteral;

/* Static address aliases are local literals and explicitly named references. */
final class AddressAliases {
	/** 1.2 has no limit; these bound the native readback and the size of one request (5000 members fill the 8 MiB request budget). */
	public const int MAX_ALIASES = 4096;
	public const int MAX_MEMBERS = 5000;
	/** Words PF reads as an address or a keyword, which a single-label host name must not shadow. */
	private const array PF_WORDS = ['any', 'all', 'self', 'no-route', 'urpf-failed', 'pass', 'port', 'from', 'to'];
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

	/**
	 * DNS members are host names; a name with one label is looked up through the search domain, as in 1.2. Numeric selectors
	 * and @ references retain their own grammar, so a name needs a letter.
	 */
	public static function hostname(string $value, bool $singleLabel = true): ?string {
		$name = strtolower(rtrim($value, '.'));
		if (($singleLabel ? $name === '' || in_array($name, self::PF_WORDS, true) : !str_contains($name, '.')) || !preg_match('/[a-z]/', $name)
			|| !\FreeSense\Validation\TextFormat::Hostname->accepts($value)) return null;
		return $name;
	}

	public static function validMember(string $member): bool {
		return str_starts_with($member, '@') ? self::validName(substr($member, 1))
			: (self::canonicalLiteral($member) !== null || self::hostname($member) !== null || AddressRange::cidrs($member) !== null);
	}

}
