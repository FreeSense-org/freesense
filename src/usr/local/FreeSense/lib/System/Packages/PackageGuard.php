<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Packages;

/**
 * The invariant of custom repositories: the FreeSense repositories always win. A plan from a custom (or the FreeBSD) repository
 * may add packages, never replace or remove one the system relies on, and never supply a name that belongs to FreeSense or the
 * base system. Every method answers with the reasons a plan is refused; an empty list means it is fine.
 */
final readonly class PackageGuard {
	/** Package names a custom repository may never supply. */
	public const string RESERVED = '/\A(FreeSense|FreeBSD|php[0-9]*-FreeSense|pkg\z|pkg-|kernel|php8)/i';
	/** Optional packages of FreeSense: the only FreeSense packages an administrator may remove. */
	public const string OPTIONAL_PREFIX = 'FreeSense-pkg-';
	public const string NAME = '/\A[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\z/D';

	public static function nameValid(string $name): bool {
		return preg_match(self::NAME, $name) === 1;
	}

	/**
	 * @param list<string> $foreign repository names that are not FreeSense's
	 * @param list<string> $system package names the FreeSense repositories supply
	 * @param list<string> $mayChange packages an explicit update may change when they come from a foreign repository
	 * @return list<string>
	 */
	public function installRefusals(PackagePlan $plan, array $foreign, array $system, array $mayChange = []): array {
		$reasons = [];
		foreach ($plan->changed as $item) {
			if (in_array($item['name'], $mayChange, true) && in_array($item['repository'], $foreign, true)) {
				continue;
			}
			$reasons[] = "It would change the installed package {$item['name']}.";
		}
		foreach ($plan->removed as $name) {
			$reasons[] = "It would remove the installed package $name.";
		}
		foreach ($plan->new as $item) {
			if (!in_array($item['repository'], $foreign, true)) {
				continue;
			}
			if (preg_match(self::RESERVED, $item['name']) === 1) {
				$reasons[] = "{$item['name']} is a name reserved for FreeSense and the base system.";
			} elseif (in_array($item['name'], $system, true)) {
				$reasons[] = "{$item['name']} is supplied by the FreeSense repositories and cannot come from another one.";
			}
		}
		return array_values(array_unique($reasons));
	}

	/**
	 * A removal also removes what depends on the package: the package and everything pkg would take with it must be an optional
	 * FreeSense package or come from a foreign repository.
	 * @param array<string,string> $origin installed package name => repository it came from
	 * @param list<string> $foreign
	 * @return list<string>
	 */
	public function removalRefusals(string $name, PackagePlan $plan, array $origin, array $foreign): array {
		if (!isset($origin[$name])) {
			return ["$name is not installed."];
		}
		$removable = static fn(string $package): bool => str_starts_with($package, self::OPTIONAL_PREFIX) || in_array($origin[$package] ?? '', $foreign, true);
		$reasons = [];
		if (!$removable($name)) {
			$reasons[] = "$name is part of the FreeSense system and cannot be removed.";
		} elseif (preg_match(self::RESERVED, $name) === 1 && !str_starts_with($name, self::OPTIONAL_PREFIX)) {
			$reasons[] = "$name is a name reserved for FreeSense and the base system.";
		}
		foreach ($plan->removed as $removed) {
			if ($removed !== $name && !$removable($removed)) {
				$reasons[] = "It would also remove $removed, which belongs to FreeSense.";
			}
		}
		return array_values(array_unique($reasons));
	}
}
