<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use Closure;
use Throwable;

/**
 * Status > DNS Resolver: the infrastructure cache (`dump_infra`, both views of the pinned status_unbound.php) and the
 * query counters (`stats_noreset`, an addition) of the running resolver, through local-unbound-control.
 */
final readonly class ResolverStatus {
	public const int MAX_ENTRIES = 5000;
	/** speed view columns (dump_infra field index) and stats view columns, as in 1.2 */
	public const array SPEED = ['ttl' => 3, 'ping' => 5, 'var' => 7, 'rtt' => 9, 'rto' => 11, 'timeoutA' => 13, 'timeoutAAAA' => 15, 'timeoutOther' => 17];
	public const array STATS = ['ednsKnown' => 19, 'ednsVersion' => 21, 'probeDelay' => 23, 'lameDnssec' => 26, 'lameRec' => 28, 'lameA' => 30, 'lameOther' => 32];
	public const array COUNTERS = ['total.num.queries' => 'queries', 'total.num.cachehits' => 'cacheHits', 'total.num.cachemiss' => 'cacheMisses',
		'total.num.prefetch' => 'prefetch', 'total.num.expired' => 'servedExpired', 'total.requestlist.avg' => 'requestListAverage',
		'total.recursion.time.avg' => 'recursionAverage', 'total.recursion.time.median' => 'recursionMedian', 'time.up' => 'uptime',
		'num.answer.secure' => 'secure', 'num.answer.bogus' => 'bogus', 'num.rrset.bogus' => 'bogusRrsets'];

	/** @param Closure(string): ?string $inspect runs one read-only control command, null while the resolver is stopped */
	public function __construct(private Closure $inspect) {}

	public static function standard(): self {
		$directory = getenv('FREESENSE_RESOLVER_DIR') ?: '/var/run/freesense-resolver';
		// No resolver state directory (never started) or no local-unbound: the page shows the resolver as stopped.
		return new self(static function (string $command) use ($directory): ?string {
			try {
				return (new ResolverService($directory))->inspect($command);
			} catch (Throwable) {
				return null;
			}
		});
	}

	public function read(bool $enabled): array {
		try {
			$infra = ($this->inspect)('dump_infra');
			$stats = $infra === null ? null : ($this->inspect)('stats_noreset');
		} catch (Throwable) {
			$infra = $stats = null;
		}
		$entries = $infra === null ? [] : self::infra($infra);
		$expired = count(array_filter($entries, static fn(array $e): bool => $e['expired']));
		$rtts = array_values(array_filter(array_map(static fn(array $e): ?string => $e['expired'] ? null : $e['rtt'], $entries), 'is_numeric'));
		return ['enabled' => $enabled, 'running' => $infra !== null, 'entries' => $entries,
			'summary' => ['servers' => count($entries), 'zones' => count(array_unique(array_column($entries, 'zone'))),
				'averageRtt' => $rtts === [] ? null : (int)round(array_sum(array_map('intval', $rtts)) / count($rtts)), 'expired' => $expired],
			'counters' => $stats === null ? null : self::counters($stats)];
	}

	/** @return list<array<string,mixed>> */
	public static function infra(string $output): array {
		$entries = [];
		foreach (preg_split('/\r?\n/', $output) ?: [] as $line) {
			$f = explode(' ', trim($line));
			if (count($f) < 4 || count($entries) >= self::MAX_ENTRIES || @inet_pton($f[0]) === false) continue;
			$expired = $f[3] === 'expired';
			$entry = ['server' => $f[0], 'zone' => substr($f[1], 0, 255), 'expired' => $expired];
			foreach (self::SPEED + self::STATS as $name => $index) {
				$value = $f[$index] ?? '';
				$entry[$name] = $expired ? ($name === 'rto' && is_numeric($f[5] ?? null) ? $f[5] : null)
					: (preg_match('/\A-?[0-9]{1,12}\z/', $value) === 1 ? $value : null);
			}
			$entries[] = $entry;
		}
		return $entries;
	}

	/** @return array<string,string> */
	public static function counters(string $output): array {
		$values = [];
		foreach (preg_split('/\r?\n/', $output) ?: [] as $line) {
			if (preg_match('/\A([a-z0-9._]+)=(-?[0-9]{1,15}(?:\.[0-9]{1,9})?)\z/', trim($line), $m) === 1 && isset(self::COUNTERS[$m[1]])) {
				$values[self::COUNTERS[$m[1]]] = $m[2];
			}
		}
		return $values;
	}
}
