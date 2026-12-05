<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Packages;

use InvalidArgumentException;

/**
 * What an Optional Package declares it may ask of the packet filter (`pfHook` in its web-packages registration), and the
 * one place that validates and names it. See planning/package-pf-hook.md for the contract.
 *
 * A declaration is data, never rules: persistent address tables with package-owned names, blocks that refer to those
 * tables, and transparent redirects of chosen ports to a loopback listener. Every limit below is a hard cap; anything
 * outside the grammar refuses the whole registration.
 */
final class PackageHookDeclaration {
	public const int MAX_ID = 24;
	public const int MAX_TABLES = 8;
	public const int MAX_BLOCKS = 8;
	public const int MAX_REDIRECTS = 4;
	public const int MAX_PORTS = 8;
	public const int DEFAULT_ENTRIES = 10000;
	public const int MAX_ENTRIES = 100000;
	/** The fixed prefix of every table and tag name this contract creates in the kernel. */
	public const string PREFIX = 'fspk_';
	public const array DIRECTIONS = ['in', 'out', 'both'];
	public const array BLOCK_FAMILIES = ['inet', 'inet6', 'any'];
	public const array REDIRECT_FAMILIES = ['inet', 'inet6'];
	public const array PROTOCOLS = ['tcp', 'udp'];
	private const string TABLE_NAME = '/\A[a-z][a-z0-9]{0,15}\z/D';
	private const string REDIRECT_ID = '/\A[a-z][a-z0-9]{0,11}\z/D';
	private const string PACKAGE_ID = '/\A[a-z][a-z0-9-]{0,23}\z/D';

	public static function validPackageId(mixed $id): bool {
		return is_string($id) && preg_match(self::PACKAGE_ID, $id) === 1;
	}

	/** The kernel name of a package table: a fixed prefix and a digest, 29 bytes (pf allows 31). */
	public static function tableName(string $package, string $table): string {
		return self::PREFIX . substr(hash('sha256', "table/$package/$table"), 0, 24);
	}

	/** The packet tag of one redirect: set by its rdr rule, required by its pass rule, so nothing else can use the pass. */
	public static function tag(string $package, string $redirect): string {
		return self::PREFIX . substr(hash('sha256', "tag/$package/$redirect"), 0, 24);
	}

	public static function ownTable(string $name): bool {
		return preg_match('/\Afspk_[0-9a-f]{24}\z/D', $name) === 1;
	}

	/** The rule label of one block direction or one redirect; at most 52 bytes, below pf's 63. */
	public static function label(string $package, string $name, ?string $direction = null): string {
		return "fs:pkg-$package-$name" . ($direction === null ? '' : "-$direction");
	}

	/**
	 * The canonical form parse() returned, read back from storage and validated again by the same grammar. A changed or tampered copy is refused.
	 * @return array{tables:array<string,int>,blocks:list<array>,redirects:array<string,array>}
	 */
	public static function fromCanonical(string $package, mixed $saved): array {
		if (!is_array($saved) || array_keys($saved) !== ['tables', 'blocks', 'redirects'] || !is_array($saved['tables']) || !is_array($saved['redirects'])) {
			throw new InvalidArgumentException('Invalid saved package firewall hook declaration.');
		}
		$hook = ['tables' => array_map(static fn(mixed $max): array => ['maxEntries' => $max], $saved['tables']), 'blocks' => $saved['blocks'],
			'redirects' => array_map(static fn(mixed $row): mixed => is_array($row) && array_key_exists('to_port', $row)
				? ['protocol' => $row['protocol'] ?? null, 'ports' => $row['ports'] ?? null, 'family' => $row['family'] ?? null, 'toPort' => $row['to_port']] : $row, $saved['redirects'])];
		$parsed = self::parse($package, $hook);
		if ($parsed !== $saved) {
			throw new InvalidArgumentException('Invalid saved package firewall hook declaration.');
		}
		return $parsed;
	}

	/**
	 * Validate the `pfHook` object of a registration and return its canonical form.
	 * @return array{tables:array<string,int>,blocks:list<array{table:string,direction:string,family:string}>,redirects:array<string,array{protocol:string,ports:list<int>,family:string,to_port:int}>}
	 */
	public static function parse(string $package, mixed $hook): array {
		if (!self::validPackageId($package)) {
			throw new InvalidArgumentException('A package that declares a firewall hook needs an id of at most 24 characters.');
		}
		if ($hook instanceof \stdClass) {
			$hook = json_decode(json_encode($hook, JSON_THROW_ON_ERROR), true, 16, JSON_THROW_ON_ERROR);
		}
		if (!is_array($hook) || array_diff(array_keys($hook), ['tables', 'blocks', 'redirects']) !== []) {
			throw new InvalidArgumentException('Invalid package firewall hook.');
		}
		$tables = $hook['tables'] ?? [];
		if (!is_array($tables) || ($tables !== [] && array_is_list($tables)) || count($tables) > self::MAX_TABLES) {
			throw new InvalidArgumentException('Invalid package firewall hook tables.');
		}
		$entries = [];
		foreach ($tables as $name => $definition) {
			$name = (string)$name;
			if (preg_match(self::TABLE_NAME, $name) !== 1 || !is_array($definition) || array_diff(array_keys($definition), ['maxEntries']) !== []) {
				throw new InvalidArgumentException('Invalid package firewall hook table.');
			}
			$max = $definition['maxEntries'] ?? self::DEFAULT_ENTRIES;
			if (!is_int($max) || $max < 1 || $max > self::MAX_ENTRIES) {
				throw new InvalidArgumentException('A package table holds between 1 and 100000 entries.');
			}
			$entries[$name] = $max;
		}
		$blocks = $hook['blocks'] ?? [];
		if (!is_array($blocks) || !array_is_list($blocks) || count($blocks) > self::MAX_BLOCKS) {
			throw new InvalidArgumentException('Invalid package firewall hook blocks.');
		}
		$seen = [];
		$list = [];
		foreach ($blocks as $block) {
			if (!is_array($block) || array_diff(array_keys($block), ['table', 'direction', 'family']) !== [] || count($block) !== 3
				|| !is_string($block['table']) || !isset($entries[$block['table']]) || !in_array($block['direction'], self::DIRECTIONS, true)
				|| !in_array($block['family'], self::BLOCK_FAMILIES, true)) {
				throw new InvalidArgumentException('Invalid package firewall hook block.');
			}
			if (isset($seen[$block['table'] . '/' . $block['direction']])
				|| ($block['direction'] === 'both' && (isset($seen[$block['table'] . '/in']) || isset($seen[$block['table'] . '/out'])))
				|| (in_array($block['direction'], ['in', 'out'], true) && isset($seen[$block['table'] . '/both']))) {
				throw new InvalidArgumentException('A table is blocked once per direction.');
			}
			$seen[$block['table'] . '/' . $block['direction']] = true;
			$list[] = ['table' => $block['table'], 'direction' => $block['direction'], 'family' => $block['family']];
		}
		$redirects = $hook['redirects'] ?? [];
		if (!is_array($redirects) || ($redirects !== [] && array_is_list($redirects)) || count($redirects) > self::MAX_REDIRECTS) {
			throw new InvalidArgumentException('Invalid package firewall hook redirects.');
		}
		$result = [];
		foreach ($redirects as $id => $redirect) {
			$id = (string)$id;
			if (preg_match(self::REDIRECT_ID, $id) !== 1 || !is_array($redirect)
				|| array_diff(array_keys($redirect), ['protocol', 'ports', 'family', 'toPort']) !== [] || count($redirect) !== 4) {
				throw new InvalidArgumentException('Invalid package firewall hook redirect.');
			}
			$ports = $redirect['ports'];
			if (!in_array($redirect['protocol'], self::PROTOCOLS, true) || !in_array($redirect['family'], self::REDIRECT_FAMILIES, true)
				|| !is_array($ports) || !array_is_list($ports) || $ports === [] || count($ports) > self::MAX_PORTS
				|| array_any($ports, static fn(mixed $port): bool => !is_int($port) || $port < 1 || $port > 65535)
				|| count(array_unique($ports)) !== count($ports)
				|| !is_int($redirect['toPort']) || $redirect['toPort'] < 1024 || $redirect['toPort'] > 65535) {
				throw new InvalidArgumentException('A redirect names tcp or udp, up to eight ports and a local port from 1024.');
			}
			sort($ports);
			$result[$id] = ['protocol' => $redirect['protocol'], 'ports' => $ports, 'family' => $redirect['family'], 'to_port' => $redirect['toPort']];
		}
		if ($entries === [] && $result === []) {
			throw new InvalidArgumentException('A firewall hook declares a table or a redirect.');
		}
		ksort($entries, SORT_STRING);
		ksort($result, SORT_STRING);
		return ['tables' => $entries, 'blocks' => $list, 'redirects' => $result];
	}
}
