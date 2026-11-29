<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Aliases;

use Closure;
use DOMDocument;
use RuntimeException;
use Throwable;

/**
 * Download the lists that are due. A list is replaced only when every one of its URLs arrived complete and the result is
 * not empty; otherwise the last good list stays. Address lists go to their PF table, port lists into the configuration.
 */
final readonly class UrlAliasRefresher {
	private const int URL_BYTES = 4194304;
	private const int TABLE_BYTES = 67108864;
	/** All URLs of one alias together, so a slow server cannot hold up every other list. */
	private const int ALIAS_SECONDS = 600;
	/** The kernel's table entry limit when System > Advanced > Firewall Maximum Table Entries is not set. */
	public const int DEFAULT_TABLE_ENTRIES = 200000;

	/**
	 * @param Closure(string $url, string $file, int $limit):void $fetch
	 * @param ?Closure(string):list<string> $resolve
	 */
	public function __construct(private UrlTables $tables, private Closure $fetch, private ?Closure $resolve = null,
		private int $tableLimit = self::DEFAULT_TABLE_ENTRIES) {}

	/** @return list<string> the entries of all URLs of one alias; throws when one of them cannot be used */
	public function download(UrlAlias $alias): array {
		$limit = $alias->table() && !$alias->ports() ? UrlList::MAX_TABLE_ENTRIES : UrlList::MAX_URL_ENTRIES;
		$entries = [];
		$deadline = time() + self::ALIAS_SECONDS;
		foreach ($alias->urls as $url) {
			if (time() >= $deadline) throw new RuntimeException('The lists of this alias took too long to download.');
			$file = tempnam(sys_get_temp_dir(), 'fs-urlalias-');
			if ($file === false) throw new RuntimeException('The list cannot be stored.');
			try {
				($this->fetch)($url, $file, $alias->table() ? self::TABLE_BYTES : self::URL_BYTES);
				$lines = new \SplFileObject($file);
				$found = UrlList::read($lines, $alias->ports(), $limit, $this->resolve);
				if ($found === []) {
					throw new RuntimeException('A list has no ' . ($alias->ports() ? 'ports' : 'addresses') . '.');
				}
				foreach ($found as $entry) $entries[$entry] = true;
			} finally {
				@unlink($file);
			}
		}
		$result = array_map(strval(...), array_keys($entries));
		sort($result, SORT_STRING);
		if (!$alias->ports() && count($result) + $this->tables->storedEntries($alias->name) > $this->tableLimit) {
			throw new RuntimeException('The lists no longer fit the packet filter: raise Firewall Maximum Table Entries above ' . $this->tableLimit . '.');
		}
		if ($alias->ports() && count($result) > AddressAliases::MAX_MEMBERS) {
			throw new RuntimeException('The port list has more than ' . AddressAliases::MAX_MEMBERS . ' entries.');
		}
		return $result;
	}

	public function status(): array {
		return $this->tables->status();
	}

	/** Keep what a save downloaded, as the first good list of the alias. */
	public function record(UrlAlias $alias, array $entries, int $now): void {
		if (!$alias->ports()) $this->tables->store($alias->name, $entries);
		$this->remember($alias, ['at' => $now, 'ok' => $now, 'entries' => count($entries), 'error' => '']);
	}

	private function remember(UrlAlias $alias, array $state): void {
		$status = $this->status();
		$status[$alias->name] = ['source' => $alias->source()] + $state;
		$this->tables->write($this->tables->path('status.json'), json_encode($status, JSON_THROW_ON_ERROR));
	}

	public function due(UrlAlias $alias, int $now): bool {
		$state = $this->status()[$alias->name] ?? null;
		return $state === null || $state['source'] !== $alias->source() || $state['error'] !== ''
			|| ($alias->ports() ? false : !$this->tables->stored($alias->name))
			|| $now - $state['ok'] >= $alias->days * 86400 - 90;
	}

	/**
	 * Download one alias and keep the result. `$storePorts` saves a downloaded port list in the configuration and puts it
	 * into effect.
	 * @param Closure(UrlAlias, list<string>):void $storePorts
	 * @return array{changed:bool,error:string,entries:int}
	 */
	public function refresh(UrlAlias $alias, Closure $storePorts, int $now): array {
		$state = ($this->status()[$alias->name] ?? []) + ['ok' => 0, 'entries' => 0];
		$changed = false;
		$error = '';
		try {
			$entries = $this->download($alias);
			if ($alias->ports()) {
				if ($entries !== $alias->members) {
					$storePorts($alias, $entries);
					$changed = true;
				}
			} else {
				$changed = $this->tables->store($alias->name, $entries);
			}
			$state['ok'] = $now;
			$state['entries'] = count($entries);
		} catch (Throwable $failure) {
			$error = $failure instanceof RuntimeException ? $failure->getMessage() : 'The list could not be used.';
			// A list imported from 1.2 is the last good one until the first download succeeds.
			if (!$alias->ports() && !$this->tables->stored($alias->name) && $alias->members !== []) {
				$changed = $this->tables->store($alias->name, $alias->members);
			}
		}
		$this->remember($alias, ['at' => $now, 'ok' => $state['ok'], 'entries' => $state['entries'], 'error' => $error]);
		return ['changed' => $changed, 'error' => $error, 'entries' => $state['entries']];
	}

	/** Drop the lists of aliases that no longer exist. */
	public function prune(DOMDocument $doc): void {
		$names = array_keys(UrlAliases::entries($doc));
		$keep = array_map($this->tables->file(...), $names);
		foreach (glob($this->tables->path('fsurl_*.txt*')) ?: [] as $file) {
			if (!in_array(preg_replace('/\.failed\z/', '', $file), $keep, true)) @unlink($file);
		}
	}
}
