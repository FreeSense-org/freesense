<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Diagnostics;

use FreeSense\Firewall\Activation\FsFilterFingerprint;
use Closure;
use FreeSense\Network\IpLiteral;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\PfFacts;
use FreeSense\System\Native\SystemInfo;
use RuntimeException;

/**
 * The packet filter boundary for FreeSense tables: typed facts for reads, pfctl for changes. Besides its own tables the two
 * the operator unblocks hosts from are listed: login protection and the connection rate limits of rules (1.2 Diagnostics >
 * Tables). Other tables are counted but never named or touched.
 */
final readonly class PfTables {
	private const int MAX_LISTING = 16384;
	/** Tables FreeSense rules fill at run time. */
	public const array RUNTIME_TABLES = ['sshguard', 'virusprot'];
	/** The status letters pfctl prints, in its order, and the helper's flag name for each. */
	private const array FLAGS = ['c' => 'const', 'p' => 'persist', 'a' => 'active', 'i' => 'inactive', 'r' => 'referenced', 'h' => 'anchored', 'C' => 'counters'];
	private Closure $command;

	public function __construct(?Closure $command = null, private PfFacts $facts = new SystemInfo()) {
		$this->command = $command ?? CommandOutput::read(...);
	}

	/** The seven status letters of one table row as `pfctl -v -s Tables` prints them. */
	public static function flagText(array $row): string {
		$flags = $row['flags'] ?? null;
		if (!is_array($flags) || !array_is_list($flags)) {
			throw new RuntimeException('Unrecognized table record.');
		}
		$text = '';
		foreach (self::FLAGS as $letter => $name) {
			$text .= in_array($name, $flags, true) ? $letter : '-';
		}
		return $text;
	}

	private function pfctl(array $arguments, int $limit): string {
		$result = ($this->command)(['/sbin/pfctl', ...$arguments], $limit);
		if ($result->exitCode !== 0) {
			throw new RuntimeException('pfctl did not complete.');
		}
		return $result->stdout;
	}

	/** @return array{tables: array<string,string>, ignored: int} owned table name => native flags */
	public function listing(): array {
		$tables = [];
		$ignored = 0;
		$rows = $this->facts->pfTables();
		if (count($rows) > self::MAX_LISTING) {
			throw new RuntimeException('Too many tables.');
		}
		foreach ($rows as $row) {
			$name = $row['name'] ?? null;
			if (!is_string($name) || $name === '' || ($row['anchor'] ?? '') !== '') {
				throw new RuntimeException('Unrecognized table record.');
			}
			if (self::visible($name)) $tables[$name] = self::flagText($row);
			else ++$ignored;
		}
		ksort($tables, SORT_STRING);
		return ['tables' => $tables, 'ignored' => $ignored];
	}

	/** @return list<string> the members as `pfctl -T show` prints them */
	public function entries(string $table): array {
		$this->owned($table);
		return array_map(self::memberText(...), $this->facts->pfTable($table));
	}

	/** One member as `pfctl -T show` prints it: a host has no prefix. A negated member is not a FreeSense table entry. */
	public static function memberText(array $row): string {
		$address = $row['address'] ?? null;
		$prefix = $row['prefix'] ?? null;
		$parsed = is_string($address) ? IpLiteral::parse($address) : null;
		$bits = $parsed?->version() === 6 ? 128 : 32;
		if ($parsed === null || $parsed->prefix !== null || !is_int($prefix) || $prefix < 0 || $prefix > $bits || ($row['not'] ?? null) !== false) {
			throw new RuntimeException('Unrecognized table entry.');
		}
		return $address . ($prefix < $bits ? '/' . $prefix : '');
	}

	/** A table is changeable only while it is owned by FreeSense and not constant (flag c). */
	public static function constant(string $flags): bool {
		return str_starts_with($flags, 'c');
	}

	private function owned(string $table): string {
		if (!self::visible($table)) {
			throw new RuntimeException('Not a FreeSense table.');
		}
		return $table;
	}

	private static function visible(string $table): bool {
		return FsFilterFingerprint::nativeName($table) || in_array($table, self::RUNTIME_TABLES, true)
			|| in_array($table, ['bogons', 'bogonsv6'], true) || preg_match('/\Afsurl_[0-9a-f]{24}\z/', $table) === 1;
	}

	/** pfctl reports counts only on stderr, so each change is confirmed by reading the table back. */
	public function remove(string $table, string $entry): int {
		$this->owned($table);
		if (IpLiteral::parse($entry) === null) {
			throw new RuntimeException('Not a table address.');
		}
		$this->pfctl(['-t', $table, '-T', 'delete', $entry], 1024);
		$remaining = $this->entries($table);
		if (in_array($entry, $remaining, true)) {
			throw new RuntimeException('pfctl did not remove the address.');
		}
		return count($remaining);
	}

	public function flush(string $table): void {
		$this->owned($table);
		$this->pfctl(['-t', $table, '-T', 'flush'], 1024);
		if ($this->entries($table) !== []) {
			throw new RuntimeException('pfctl did not empty the table.');
		}
	}
}
