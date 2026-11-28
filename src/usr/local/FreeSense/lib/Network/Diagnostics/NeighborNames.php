<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Diagnostics;

use FreeSense\Network\IpLiteral;
use Closure;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\TextFormat;
use RuntimeException;

/** Reverse-resolve neighbor addresses with the FreeBSD resolver, bounded by count and time. */
final readonly class NeighborNames {
	public const int MAX_HOSTS = 64;
	private const int BUDGET_NS = 3000000000;

	public function __construct(private Closure $command = CommandOutput::read(...)) {}

	/** @return array{0:array,1:bool} the rows with a `host` where one was found, and whether lookups were cut short */
	public function annotate(array $rows): array {
		$names = [];
		$limited = false;
		$until = hrtime(true) + self::BUDGET_NS;
		foreach ($rows as &$row) {
			$address = self::address($row['ip']);
			if ($address === null) {
				continue;
			}
			if (!array_key_exists($address, $names)) {
				if (count($names) >= self::MAX_HOSTS || hrtime(true) >= $until) {
					$limited = true;
					continue;
				}
				$names[$address] = $this->find($address);
			}
			if ($names[$address] !== null) {
				$row['host'] = $names[$address];
			}
		}
		unset($row);
		return [$rows, $limited];
	}

	/** Link-local addresses are skipped: they never have a useful reverse name. */
	private static function address(string $value): ?string {
		$ip = IpLiteral::parse(explode('%', $value, 2)[0]);
		if ($ip === null || $ip->prefix !== null) {
			return null;
		}
		$text = $ip->selector();
		return $ip->version() === 6 && preg_match('/\Afe[89ab][0-9a-f]:/i', $text) === 1 ? null : $text;
	}

	private function find(string $address): ?string {
		try {
			$result = ($this->command)(['/bin/timeout', '-k', '0.1s', '0.2s', '/usr/bin/getent', 'hosts', $address], 4096);
		} catch (RuntimeException) {
			return null;
		}
		if ($result->exitCode !== 0) {
			return null;
		}
		foreach (explode("\n", $result->stdout) as $line) {
			[$found, $name] = array_pad(preg_split('/\s+/', trim($line), 3), 2, '');
			if (self::address($found) !== $address) {
				continue;
			}
			$name = strtolower(rtrim($name, '.'));
			if (TextFormat::DnsDomain->accepts($name) && IpLiteral::parse($name) === null) {
				return $name;
			}
		}
		return null;
	}
}
