<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Aliases;

use Closure;
use DOMDocument;
use FreeSense\System\CommandOutput;
use RuntimeException;

/**
 * The PF tables of URL and URL table aliases with addresses. Like the bogon tables they are owned outside the confirmed
 * policy: rules only reference them, and their members follow the last good downloaded list, kept on disk and loaded after
 * every activation and update. A list is only ever replaced by another non-empty valid one. A load the packet filter refused
 * is recorded beside the list until a later load succeeds.
 */
final readonly class UrlTables {
	/** Marks the membership of a table in a candidate as externally owned. */
	public const string EXTERNAL = '!url';
	public const string STATE = '/var/db/freesense-aliastables';

	private string $directory;

	/** @param ?Closure(list<string>, int): CommandOutput $command */
	public function __construct(?string $directory = null, private ?Closure $command = null) {
		$this->directory = $directory ?? (getenv('FREESENSE_URL_TABLE_DIR') ?: self::STATE);
	}

	public static function tableName(string $alias): string {
		return 'fsurl_' . substr(hash('sha256', $alias), 0, 24);
	}

	public static function ownTable(string $table): bool {
		return preg_match('/\Afsurl_[0-9a-f]{24}\z/', $table) === 1;
	}

	public function file(string $alias): string {
		return $this->directory . '/' . self::tableName($alias) . '.txt';
	}

	public function stored(string $alias): bool {
		clearstatcache(true, $this->file($alias));
		return is_file($this->file($alias)) && filesize($this->file($alias)) > 0;
	}

	/** Whether the last attempt to put the list into the packet filter failed. */
	public function loadFailed(string $alias): bool {
		clearstatcache(true, $this->file($alias) . '.failed');
		return is_file($this->file($alias) . '.failed');
	}

	/** The entries of all stored lists except one alias, for the packet filter's table entry limit. */
	public function storedEntries(string $except): int {
		$total = 0;
		foreach (glob($this->path('fsurl_*.txt')) ?: [] as $file) {
			if ($file !== $this->file($except)) $total += substr_count((string)file_get_contents($file), "\n");
		}
		return $total;
	}

	/** @param list<string> $entries @return bool whether the stored list changed */
	public function store(string $alias, array $entries): bool {
		if ($entries === []) throw new RuntimeException('An empty list never replaces a stored one.');
		$text = implode("\n", $entries) . "\n";
		if ($this->stored($alias) && file_get_contents($this->file($alias)) === $text) return false;
		$this->write($this->file($alias), $text);
		return true;
	}

	public function write(string $path, string $text): void {
		if (!is_dir($this->directory) && !@mkdir($this->directory, 0755, true) && !is_dir($this->directory)) {
			throw new RuntimeException('The alias list directory cannot be created.');
		}
		$temporary = $this->directory . '/.' . bin2hex(random_bytes(6));
		if (@file_put_contents($temporary, $text) !== strlen($text) || !@rename($temporary, $path)) {
			@unlink($temporary);
			throw new RuntimeException('The alias list cannot be written.');
		}
	}

	public function path(string $name): string {
		return $this->directory . '/' . $name;
	}

	/** @return array<string,array{source:string,at:int,ok:int,entries:int,error:string}> the last result per alias */
	public function status(): array {
		$text = @file_get_contents($this->path('status.json'));
		$data = is_string($text) ? json_decode($text, true) : null;
		return is_array($data) ? $data : [];
	}

	/** Replace the live members of one table from its stored list. Without a stored list the table is left alone. */
	public function load(string $alias): bool {
		if (!$this->stored($alias)) return false;
		try {
			$loaded = ($this->command ?? CommandOutput::read(...))(['/sbin/pfctl', '-q', '-t', self::tableName($alias), '-T', 'replace', '-f',
				$this->file($alias)], 65536)->exitCode === 0;
		} catch (RuntimeException) {
			$loaded = false;
		}
		if (!$loaded) {
			@file_put_contents($this->file($alias) . '.failed', '');
			throw new RuntimeException("The table of the alias $alias could not be loaded.");
		}
		if ($this->loadFailed($alias)) @unlink($this->file($alias) . '.failed');
		return true;
	}

	/**
	 * Fill the tables before the rules that reference them are loaded, so no rule is ever live against a table that was
	 * meant to be full. A pass rule that inverts a list would pass everything without it: then nothing is loaded at all.
	 *
	 * @param list<string> $aliases the tables of a candidate
	 * @param list<string> $inverted those a pass rule inverts
	 */
	public function preload(array $aliases, array $inverted): void {
		foreach ($aliases as $alias) {
			try {
				$loaded = $this->load($alias);
			} catch (RuntimeException) {
				$loaded = false;
			}
			if (!$loaded && in_array($alias, $inverted, true)) {
				throw new RuntimeException("The list of the alias $alias is not in the packet filter, and a pass rule inverts it. The policy was not applied.");
			}
		}
	}

	/** @param array<string,list<string>> $aliases the address memberships of an activated candidate */
	public static function referenced(array $aliases): array {
		return array_keys(array_filter($aliases, static fn(array $members): bool => $members === [self::EXTERNAL]));
	}

	/** @return list<string> the aliases a pass rule record matches inverted */
	public static function invertedPasses(array $rule): array {
		$names = [];
		foreach (($rule['action'] ?? null) === 'pass' ? ['source', 'destination'] : [] as $side) {
			if (($rule[$side . '_not'] ?? false) && str_starts_with((string)($rule[$side] ?? ''), '@')) $names[] = substr($rule[$side], 1);
		}
		return $names;
	}

	/**
	 * 1.2 left out a rule whose list had never been downloaded. Here such a table is merely empty, which matches nothing,
	 * except where a pass rule inverts it and would then pass everything: those rules wait until the list is downloaded and
	 * the packet filter has taken it.
	 * @return array{0:array,1:array} the rule records and their validated forms
	 */
	public function withoutOpenInversions(DOMDocument $doc, array $records, array $validated): array {
		$aliases = UrlAliases::entries($doc);
		if ($aliases === []) return [$records, $validated];
		$drop = [];
		$dropValidated = [];
		// A record stored for IPv4 and IPv6 together has two validated halves.
		$position = 0;
		foreach (array_values($records) as $index => $rule) {
			$width = ($rule['family'] ?? null) === \FreeSense\Firewall\PolicyRule::DUAL ? 2 : 1;
			if (array_any(self::invertedPasses($rule), fn(string $name): bool => isset($aliases[$name]) && !$aliases[$name]->ports()
				&& (!$this->stored($name) || $this->loadFailed($name)))) {
				$drop[$index] = true;
				for ($half = 0; $half < $width; ++$half) {
					$dropValidated[$position + $half] = true;
				}
			}
			$position += $width;
		}
		return $drop === [] ? [$records, $validated]
			: [array_values(array_diff_key(array_values($records), $drop)), array_values(array_diff_key($validated, $dropValidated))];
	}
}
