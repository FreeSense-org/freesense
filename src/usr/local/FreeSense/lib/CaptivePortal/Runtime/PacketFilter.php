<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Runtime;

use Closure;
use InvalidArgumentException;
use RuntimeException;

/**
 * The portal's native commands: rules inside its own pf anchors, their counters, the dummynet pipes and state removal. Only
 * `cpzoneid_<id>_<kind>/<key>` anchors can be written, so nothing here can change the confirmed firewall policy.
 */
final readonly class PacketFilter {
	private const string ANCHOR = '~\Acpzoneid_[1-9][0-9]{0,4}_(?:auth|passthrumac|allowedhosts)/[a-z0-9_.]{1,64}\z~D';

	/** @param ?Closure(list<string>,?string):array{int,string} $run */
	public function __construct(private ?Closure $run = null) {}

	/** Replace the rules of one anchor; empty rules empty it. */
	public function load(string $anchor, string $rules): void {
		$this->command(['/sbin/pfctl', '-q', '-a', self::anchor($anchor), '-f', '-'], $rules);
	}

	/** `pfctl -vv -s ethernet` of one anchor: each rule followed by its counters and last activity. */
	public function counters(string $anchor): string {
		return $this->command(['/sbin/pfctl', '-a', self::anchor($anchor), '-vv', '-s', 'ethernet']);
	}

	/** @param list<string> $addresses IPv4 */
	public function replaceTable(string $anchor, string $table, array $addresses): void {
		if (preg_match('/\Acpzoneid_[0-9]{1,5}_hostname_[0-9]{1,5}\z/D', $table) !== 1
			|| array_any($addresses, static fn(string $ip): bool => filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false)) {
			throw new InvalidArgumentException('Invalid portal address table.');
		}
		$this->command(['/sbin/pfctl', '-q', '-a', self::anchor($anchor), '-t', $table, '-T', 'replace', ...$addresses]);
	}

	/** End the states from and to one client, so a removed permission ends at once. */
	public function killStates(string $ip): void {
		if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) return;
		$this->command(['/sbin/pfctl', '-q', '-k', $ip]);
		$this->command(['/sbin/pfctl', '-q', '-k', '0.0.0.0/0', '-k', $ip]);
		$this->command(['/sbin/pfctl', '-q', '-K', $ip]);
	}

	/** A bandwidth of 0 does not limit. */
	public function pipe(int $number, int $kbit): void {
		$this->command(['/sbin/dnctl', '-q', 'pipe', (string)$number, 'config', 'bw', max(0, $kbit) . 'Kbit/s', 'queue', '100', 'buckets', '16']);
	}

	public function deletePipe(int $number): void {
		$this->command(['/sbin/dnctl', '-q', 'pipe', 'delete', (string)$number], tolerate: true);
	}

	public function prepare(): void {
		$this->command(['/sbin/kldload', '-n', 'dummynet']);
	}

	private static function anchor(string $anchor): string {
		if (preg_match(self::ANCHOR, $anchor) !== 1) throw new InvalidArgumentException('Invalid portal anchor.');
		return $anchor;
	}

	/** @param list<string> $argv */
	private function command(array $argv, ?string $input = null, bool $tolerate = false): string {
		[$code, $output] = $this->run === null ? self::native($argv, $input) : ($this->run)($argv, $input);
		if ($code !== 0 && !$tolerate) throw new RuntimeException('The native command ' . basename($argv[0]) . " failed with status $code.");
		return $output;
	}

	/** @return array{int,string} */
	private static function native(array $argv, ?string $input): array {
		if (PHP_OS !== 'FreeBSD') throw new RuntimeException('The captive portal requires FreeBSD.');
		$process = proc_open($argv, [0 => $input === null ? ['file', '/dev/null', 'r'] : ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']],
			$pipes, '/', ['LC_ALL' => 'C', 'TZ' => 'UTC', 'PATH' => '/sbin:/bin:/usr/sbin:/usr/bin']);
		if ($process === false) throw new RuntimeException('Cannot start ' . basename($argv[0]) . '.');
		if ($input !== null) {
			fwrite($pipes[0], $input);
			fclose($pipes[0]);
		}
		$output = (string)stream_get_contents($pipes[1], 262144);
		fclose($pipes[1]);
		return [proc_close($process), $output];
	}
}
