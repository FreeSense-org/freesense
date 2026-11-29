<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Activation;

use FreeSense\Firewall\Aliases\AddressAliases;
use RuntimeException;

/** Compare complete top-level native generations, including tables kept alive by retired rules. */
final class FsFilterFingerprint {
	public const string ACTIVE = 'c-a-r--';
	private const string INACTIVE = 'c-air--';

	public static function nativeName(string $name): bool {
		return preg_match('/\Afs20a_[0-9a-f]{24}\z/', $name) === 1;
	}

	public static function members(array $rows): string {
		$members = [];
		foreach ($rows as $row) {
			$literal = AddressAliases::canonicalLiteral($row);
			if ($literal === null) {
				throw new RuntimeException('Invalid native PF table address.');
			}
			$members[] = $literal;
		}
		sort($members, SORT_STRING);
		if (count(array_unique($members, SORT_STRING)) !== count($members)) {
			throw new RuntimeException('Duplicate native PF table address.');
		}
		return hash('sha256', implode("\n", $members));
	}

	public static function tablesFor(SavedCandidate $candidate): array {
		$tables = [];
		foreach ($candidate->tables as $name => $members) {
			$tables[$name] = ['flags' => self::ACTIVE, 'members_sha256' => self::members($members)];
		}
		return $tables;
	}

	/** The kernel names a wildcard anchor call with or without its `/*`. */
	public static function anchorName(string $call): string {
		return trim(str_ends_with($call, '/*') ? substr($call, 0, -2) : $call, '/');
	}

	/** The Ethernet rules of the main ruleset without their counters, in evaluation order. */
	public static function ethernet(array $rows): string {
		return hash('sha256', json_encode(array_map(static fn(array $row): array => [$row['action'], $row['direction'], (bool)($row['quick'] ?? false),
			$row['interface'], (bool)($row['interface_not'] ?? false), $row['protocol'], array_values($row['labels']),
			self::anchorName($row['anchor'])], array_values($rows)), JSON_THROW_ON_ERROR));
	}

	public static function same(array $a, array $b): bool {
		return self::sameRules($a, $b) && ($a['tables'] ?? []) === ($b['tables'] ?? []);
	}

	private static function sameRules(array $a, array $b): bool {
		return $a['enabled'] === $b['enabled'] && $a['empty'] === $b['empty']
			&& ($a['source_tracking_timeout'] ?? 0) === ($b['source_tracking_timeout'] ?? 0)
			&& $a['filter_sha256'] === $b['filter_sha256'] && $a['nat_sha256'] === $b['nat_sha256']
			&& ($a['ether_sha256'] ?? null) === ($b['ether_sha256'] ?? null);
	}

	/** PF loads rules before this global option. Zero uses the original native fingerprint shape. */
	public static function withTimeout(array $rules, int $seconds): array {
		if ($seconds === 0) unset($rules['source_tracking_timeout']);
		else $rules['source_tracking_timeout'] = $seconds;
		return $rules;
	}

	/** Verify the staged rules and known prior tables across the two native operations. */
	public static function pendingRules(array $seen, array $target, array $before): bool {
		return self::remaining($seen, $target, $before['tables'] ?? []) !== null || self::awaitingTimeout($seen, $target, $before);
	}

	public static function awaitingTimeout(array $seen, array $target, array $before): bool {
		$seconds = $before['source_tracking_timeout'] ?? 0;
		return $seconds !== ($target['source_tracking_timeout'] ?? 0) && ($seen['source_tracking_timeout'] ?? 0) === $seconds
			&& self::remaining($seen, self::withTimeout($target, $seconds), $before['tables'] ?? []) !== null;
	}

	/** A successful load can retain an exact subset of the old unreferenced tables until PF collects them. */
	public static function remaining(array $seen, array $target, array $predecessorTables): ?array {
		if (!self::sameRules($seen, $target)) {
			return null;
		}
		$actual = $seen['tables'] ?? [];
		$wanted = $target['tables'] ?? [];
		foreach ($wanted as $name => $table) {
			if (($actual[$name] ?? null) !== $table) {
				return null;
			}
		}
		$retired = array_diff_key($actual, $wanted);
		foreach ($retired as $name => $table) {
			if (($predecessorTables[$name] ?? null) !== $table || $table['flags'] !== self::ACTIVE) {
				return null;
			}
		}
		return $retired;
	}

	/** A refused table transaction can mark an otherwise unchanged predecessor both active and inactive. */
	public static function afterRefusal(array $seen, array $before): bool {
		$normalized = $seen;
		foreach ($seen['tables'] ?? [] as $name => $table) {
			if ($table['flags'] === self::INACTIVE) {
				$normalized['tables'][$name]['flags'] = self::ACTIVE;
			}
		}
		return $normalized !== $seen && self::same($normalized, $before);
	}
}
