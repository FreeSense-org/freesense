<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Routing;

use FreeSense\Network\IpLiteral;
use Closure;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\TextFormat;
use RuntimeException;

/** Resolve only literal hosts from the displayed route rows. */
final readonly class RouteNameLookup {
	private const int MAX_HOSTS = 24;
	private const int BUDGET_NS = 1500000000;

	public function __construct(private Closure $command = CommandOutput::read(...)) {}

	public function annotate(array $rows): array {
		$names = [];
		$until = hrtime(true) + self::BUDGET_NS;
		$limited = false;
		foreach ($rows as &$row) {
			foreach (['destination','gateway'] as $field) {
				$host = self::host($row[$field]);
				if ($host === null) continue;
				if (!array_key_exists($host, $names)) {
					if (count($names) >= self::MAX_HOSTS || hrtime(true) >= $until) {
						$limited = true;
						continue;
					}
					$names[$host] = $this->find($host);
				}
				if ($names[$host] !== null) $row[$field . 'Name'] = $names[$host];
			}
		}
		unset($row);
		return ['rows'=>$rows, 'resolutionLimited'=>$limited];
	}

	private static function host(string $value): ?string {
		[$host,$prefix] = array_pad(explode('/', $value, 2), 2, null);
		$ip = IpLiteral::parse(explode('%', $host, 2)[0]);
		if ($ip === null || ($prefix !== null && $prefix !== ($ip->version() === 4 ? '32' : '128'))) return null;
		return $ip->selector();
	}

	private function find(string $host): ?string {
		try {
			$result = ($this->command)(['/bin/timeout','-k','0.1s','0.2s','/usr/bin/getent','hosts',$host], 4096);
		} catch (RuntimeException) {
			return null;
		}
		if ($result->exitCode !== 0) return null;
		foreach (explode("\n", $result->stdout) as $line) {
			[$address,$name] = array_pad(preg_split('/\s+/',trim($line),3),2,'');
			if (self::host($address) !== $host) continue;
			$name = strtolower(rtrim($name,'.'));
			if (TextFormat::DnsDomain->accepts($name) && IpLiteral::parse($name) === null) return $name;
		}
		return null;
	}
}
