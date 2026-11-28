<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Diagnostics;

use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\SystemInfo;

/** Project the kernel socket list for one address family: the listening sockets, or every socket. */
final readonly class SocketTable {
	private const int MAX_FIELD = 128;

	public function __construct(private NetworkFacts $facts = new SystemInfo()) {}

	private static function text(string $value, bool $spaces = false): string {
		return substr(preg_replace($spaces ? '/[^\x20-\x7e]/' : '/[^\x21-\x7e]/', '?', $value), 0, self::MAX_FIELD);
	}

	/** An endpoint as sockstat printed it: `address:port`, with `*` for an unspecified address or port. */
	public static function endpoint(array $end): string {
		return (($end['address'] ?? '') === '' ? '*' : $end['address']) . ':' . (($end['port'] ?? 0) === 0 ? '*' : $end['port']);
	}

	/**
	 * @param list<array<string,mixed>> $sockets
	 * @return list<array{user:string,command:string,pid:string,fd:string,proto:string,local:string,foreign:string,extra:string}>
	 */
	public static function project(array $sockets): array {
		$rows = [];
		foreach ($sockets as $socket) {
			$rows[] = ['user' => self::text((string)$socket['user']), 'command' => self::text((string)$socket['command']), 'pid' => self::text((string)$socket['pid']),
				'fd' => self::text((string)$socket['fd']), 'proto' => strtolower(self::text((string)$socket['proto'])), 'local' => self::text(self::endpoint($socket['local'])),
				'foreign' => self::text(self::endpoint($socket['foreign'])), 'extra' => ''];
		}
		return $rows;
	}

	public function read(SocketFilter $filter): array {
		$listed = $this->facts->sockets($filter->family === 6 ? 'inet6' : 'inet');
		$all = self::project($filter->all ? $listed : array_values(array_filter($listed, static fn(array $socket): bool => $socket['listening'] === true)));
		$protocols = [];
		$tcp = $udp = 0;
		foreach ($all as $row) {
			$protocols[$row['proto']] = ($protocols[$row['proto']] ?? 0) + 1;
			if (str_starts_with($row['proto'], 'tcp')) {
				++$tcp;
			} elseif (str_starts_with($row['proto'], 'udp')) {
				++$udp;
			}
		}
		ksort($protocols);
		$hits = array_values(array_filter($all, $filter->matches(...)));
		$rows = array_slice($hits, 0, $filter->limit);
		return ['family' => $filter->family === 6 ? 'ipv6' : 'ipv4', 'showAll' => $filter->all, 'rows' => $rows, 'total' => count($all),
			'matched' => count($hits), 'truncated' => count($hits) > count($rows), 'protocols' => array_map('strval', array_keys($protocols)),
			'counts' => ['tcp' => $tcp, 'udp' => $udp]];
	}
}
