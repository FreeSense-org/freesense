<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Aliases;

use Closure;
use RuntimeException;

/**
 * The entries of a downloaded list, read as 1.2 read them: `#`, `;` and `$` lines are comments, the first word of a line is
 * the entry, host names are resolved and anything else is skipped. A list beyond the limit is refused, never truncated.
 */
final class UrlList {
	public const int MAX_URL_ENTRIES = 5000;
	public const int MAX_TABLE_ENTRIES = 500000;
	private const int MAX_HOSTNAMES = 1000;

	/**
	 * @param iterable<string> $lines
	 * @param ?Closure(string):list<string> $resolve host name to addresses
	 * @return list<string>
	 */
	public static function read(iterable $lines, bool $ports, int $limit, ?Closure $resolve = null): array {
		$entries = [];
		$names = 0;
		foreach ($lines as $line) {
			if (!is_string($line)) continue;
			$line = trim($line, " \t\r\n\xEF\xBB\xBF");
			if ($line === '' || str_contains('#;$', $line[0])) continue;
			$word = preg_split('/[\s#;]+/', $line, 2)[0];
			if ($ports) {
				if (preg_match('/\A([0-9]{1,5})-([0-9]{1,5})\z/', $word, $m) === 1) $word = "$m[1]:$m[2]";
				$values = preg_match('/\A[0-9]{1,5}(?::[0-9]{1,5})?\z/', $word) === 1 ? [PortIntervals::canonicalMember($word)] : [];
			} else {
				$literal = AddressAliases::canonicalLiteral($word);
				$values = $literal === null ? [] : [$literal];
				if ($values === [] && $resolve !== null && $names < self::MAX_HOSTNAMES && ($host = AddressAliases::hostname($word, false)) !== null) {
					++$names;
					$values = array_map(AddressAliases::canonicalLiteral(...), $resolve($host));
				}
			}
			foreach ($values as $value) {
				if ($value !== null) $entries[$value] = true;
			}
			if (count($entries) > $limit) {
				throw new RuntimeException("The list has more than $limit entries.");
			}
		}
		$result = array_map(strval(...), array_keys($entries));
		sort($result, SORT_STRING);
		return $result;
	}

	/** @return list<string> */
	public static function resolveHost(string $name): array {
		$records = @dns_get_record($name, DNS_A | DNS_AAAA) ?: [];
		return array_values(array_filter(array_map(static fn(array $row): string => $row['ip'] ?? $row['ipv6'] ?? '', $records)));
	}
}
