<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Packages;

use Closure;
use FreeSense\Firewall\Aliases\AddressAliases;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Network\IpLiteral;
use FreeSense\System\CommandOutput;
use InvalidArgumentException;
use RuntimeException;

/**
 * The only way package code changes the members of its pf tables (`freesense-pf-table`, root only). A package names itself, a
 * table it declared in its registration and one of five verbs; everything else is fixed here:
 *
 * - the table must be declared by an installed package (PackageHookDeclaration) and is addressed by its derived kernel name;
 * - addresses are literal IPv4/IPv6 hosts or aligned networks: no names, no `!`, no ranges, no pf syntax; they never reach a
 *   command line (a private 0600 file is the only input of pfctl), and no shell is involved;
 * - never loopback, unspecified, multicast, broadcast, reserved, link-local or IPv4-mapped space, and no network shorter than
 *   /8 (IPv4) or /16 (IPv6): a package cannot list "everything";
 * - per call at most 100000 addresses, per table at most the declared `maxEntries`, counted before the change under a lock.
 *
 * It never writes a rule, an anchor or another table.
 */
final class PackageTables {
	public const int MAX_CALL = 100000;
	public const int MAX_BYTES = 8388608;
	public const int MIN_PREFIX4 = 8;
	public const int MIN_PREFIX6 = 16;
	public const int MAX_KILL = 256;
	public const array VERBS = ['add', 'delete', 'replace', 'flush', 'count'];
	private const array RESERVED4 = ['0.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/3'];
	/** IPv6 accepted: global unicast and unique local. Everything else (loopback, mapped, multicast, link-local ...) is refused. */
	private const array ALLOWED6 = ['2000::/3', 'fc00::/7'];

	/** @param ?Closure(list<string>, int): CommandOutput $run a test supplies the command runner */
	public function __construct(private string $prefix = '/usr/local', private ?Closure $run = null, private string $lock = '/var/run/freesense-pf-table.lock') {}

	/**
	 * @param list<string> $addresses
	 * @return array{table:string,verb:string,count:int,killed:int}
	 */
	public function run(string $package, string $table, string $verb, array $addresses = [], bool $killStates = false): array {
		if (!in_array($verb, self::VERBS, true)) throw new InvalidArgumentException('Unknown table operation.');
		$max = $this->declared($package, $table);
		$list = $this->validate($addresses, $verb);
		if ($killStates && ($verb !== 'add' || count($list) > self::MAX_KILL)) {
			throw new InvalidArgumentException('End states only when adding up to 256 addresses.');
		}
		$name = PackageHookDeclaration::tableName($package, $table);
		$lock = @fopen($this->lock, 'c');
		if ($lock === false || !flock($lock, LOCK_EX)) throw new RuntimeException('The table lock is unavailable.');
		try {
			// The table exists and is persistent before any change; pf keeps its members across ruleset loads.
			$this->pfctl(['-t', $name, '-T', 'add'], 64);
			$current = $this->members($name);
			if ($verb === 'count') return ['table' => $table, 'verb' => $verb, 'count' => count($current), 'killed' => 0];
			if ($verb === 'flush') {
				$this->pfctl(['-t', $name, '-T', 'flush'], 64);
				return ['table' => $table, 'verb' => $verb, 'count' => 0, 'killed' => 0];
			}
			$after = match ($verb) {
				'add' => count(array_unique([...$current, ...$list])),
				'replace' => count($list),
				default => max(0, count($current) - count($list)),
			};
			if ($after > $max) throw new InvalidArgumentException("The table $table holds at most $max addresses.");
			$this->file($list, function (string $path) use ($name, $verb): void {
				$this->pfctl(['-t', $name, '-T', $verb, '-f', $path], 4096);
			});
			$killed = 0;
			foreach ($killStates ? $list : [] as $address) {
				// The states of a newly blocked address would otherwise outlive the block: end them in both directions.
				$any = str_contains($address, ':') ? '::/0' : '0.0.0.0/0';
				$this->pfctl(['-k', $address], 4096);
				$this->pfctl(['-k', $any, '-k', $address], 4096);
				$killed++;
			}
			return ['table' => $table, 'verb' => $verb, 'count' => $this->countMembers($name), 'killed' => $killed];
		} finally {
			flock($lock, LOCK_UN);
			fclose($lock);
		}
	}

	/** The members of one declared table, canonical, for a package's own status page. @return list<string> */
	public function show(string $package, string $table): array {
		$this->declared($package, $table);
		return $this->members(PackageHookDeclaration::tableName($package, $table));
	}

	/** The declared maximum of an installed package's table; anything else is refused. */
	private function declared(string $package, string $table): int {
		if (!PackageHookDeclaration::validPackageId($package) || preg_match('/\A[a-z][a-z0-9]{0,15}\z/D', $table) !== 1) {
			throw new InvalidArgumentException('Unknown package table.');
		}
		$declaration = (PackageRegistration::installed($this->prefix)[$package] ?? null)?->pfHook;
		if ($declaration === null || !isset($declaration['tables'][$table])) throw new InvalidArgumentException('Unknown package table.');
		return $declaration['tables'][$table];
	}

	/**
	 * Canonical literals, in order, unique. Any refused address refuses the whole call: nothing is partly applied.
	 * @param list<string> $addresses
	 * @return list<string>
	 */
	public function validate(array $addresses, string $verb = 'add'): array {
		if (in_array($verb, ['flush', 'count'], true)) {
			if ($addresses !== []) throw new InvalidArgumentException('This operation takes no addresses.');
			return [];
		}
		if (!array_is_list($addresses) || count($addresses) > self::MAX_CALL) {
			throw new InvalidArgumentException('Give up to 100000 addresses.');
		}
		$result = [];
		foreach ($addresses as $address) {
			if (!is_string($address)) throw new InvalidArgumentException('Invalid address.');
			$result[self::accept($address)] = true;
		}
		return array_keys($result);
	}

	/** @return string the canonical address or network, or an InvalidArgumentException */
	public static function accept(string $address): string {
		$canonical = AddressAliases::canonicalLiteral($address);
		$ip = $canonical === null || $address !== trim($address) || preg_match('/\A[0-9a-fA-F:.\/]+\z/D', $address) !== 1 ? null : IpLiteral::parse($canonical);
		if ($ip === null) throw new InvalidArgumentException('Only literal IP addresses and networks are accepted.');
		$v4 = $ip->version() === 4;
		if (($ip->prefix ?? ($v4 ? 32 : 128)) < ($v4 ? self::MIN_PREFIX4 : self::MIN_PREFIX6)) {
			throw new InvalidArgumentException('That network is too large to block.');
		}
		$allowed = $v4 ? !array_any(self::RESERVED4, static fn(string $range): bool => $ip->overlaps(IpLiteral::parse($range)))
			: array_any(self::ALLOWED6, static fn(string $range): bool => IpLiteral::parse($range)->overlaps($ip) && self::within($ip, IpLiteral::parse($range)));
		if (!$allowed) throw new InvalidArgumentException('That address is reserved and cannot be blocked.');
		return $canonical;
	}

	/** Whether the whole of $inner lies inside $outer (an overlap with a longer inner prefix is containment). */
	private static function within(IpLiteral $inner, IpLiteral $outer): bool {
		return ($inner->prefix ?? 128) >= ($outer->prefix ?? 128);
	}

	/** @return list<string> */
	private function members(string $name): array {
		$out = $this->exec(['-t', $name, '-T', 'show'], self::MAX_BYTES);
		$members = array_values(array_filter(array_map('trim', explode("\n", $out)), static fn(string $line): bool => $line !== ''));
		if (count($members) > PackageHookDeclaration::MAX_ENTRIES) throw new RuntimeException('The table is larger than the managed limit.');
		return array_map(static fn(string $line): string => AddressAliases::canonicalLiteral($line) ?? throw new RuntimeException('Unrecognized table member.'), $members);
	}

	private function countMembers(string $name): int {
		return count($this->members($name));
	}

	/** @param list<string> $list @param Closure(string):void $use */
	private function file(array $list, Closure $use): void {
		$file = tmpfile();
		if ($file === false) throw new RuntimeException('The private table input cannot be created.');
		try {
			$path = stream_get_meta_data($file)['uri'];
			$text = $list === [] ? '' : implode("\n", $list) . "\n";
			if ((fileperms($path) & 0777) !== 0600 || fwrite($file, $text) !== strlen($text) || !fflush($file)) {
				throw new RuntimeException('The private table input cannot be prepared.');
			}
			$use($path);
		} finally {
			fclose($file);
		}
	}

	private function pfctl(array $arguments, int $maxBytes): void {
		$this->exec($arguments, $maxBytes);
	}

	private function exec(array $arguments, int $maxBytes): string {
		$argv = ['/sbin/pfctl', '-q', ...$arguments];
		if ($this->run === null && (PHP_OS !== 'FreeBSD' || !file_exists('/dev/pf'))) throw new RuntimeException('The native packet filter is unavailable.');
		$result = $this->run === null ? CommandOutput::read($argv, $maxBytes, ['LC_ALL' => 'C', 'PATH' => '/sbin:/bin:/usr/sbin:/usr/bin'])
			: ($this->run)($argv, $maxBytes);
		if ($result->exitCode !== 0 || str_contains($result->stdout, "\0")) throw new RuntimeException('The native packet filter operation failed.');
		return $result->stdout;
	}
}
