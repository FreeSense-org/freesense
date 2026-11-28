<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Aliases;

use InvalidArgumentException;

/** A generation freezes numeric port intervals separately for each referenced transport. */
final class PortAliasBindings {
	public static function required(array $records): array {
		if (!array_column($records, 'source_port_alias') && !array_column($records, 'destination_port_alias')) {
			return [];
		}
		$required = [];
		foreach ($records as $record) {
			foreach (['source_port_alias', 'destination_port_alias'] as $field) {
				if (!array_key_exists($field, $record)) {
					continue;
				}
				$name = $record[$field];
				if (!is_string($name) || !AliasGraph::validName($name)) {
					throw new InvalidArgumentException('Choose a valid port alias.');
				}
				$protocols = match ($record['protocol'] ?? null) {
					'tcp/udp' => ['tcp', 'udp'], 'tcp', 'udp' => [$record['protocol']],
					default => throw new InvalidArgumentException('Port aliases require TCP or UDP.'),
				};
				foreach ($protocols as $protocol) {
					$required[$name][$protocol] = true;
				}
			}
		}
		ksort($required, SORT_STRING);
		return $required;
	}

	public static function resolve(AliasGraph $graph, array $records): array {
		$required = self::required($records);
		$members = $graph->resolve(array_keys($required));
		$sets = [];
		foreach ($required as $name => $protocols) {
			foreach (['tcp', 'udp'] as $protocol) {
				if (isset($protocols[$protocol])) {
					$sets[$name][$protocol] = PortIntervals::resolve($members[$name], $protocol)->bounds;
				}
			}
		}
		return $sets;
	}

	public static function verify(array $sets, array $records): void {
		$required = self::required($records);
		if (array_diff_key($sets, $required) || array_diff_key($required, $sets)) {
			throw new InvalidArgumentException('The candidate must contain exactly the selected port aliases.');
		}
		$total = 0;
		foreach ($sets as $name => $protocols) {
			if (!is_array($protocols) || array_diff_key($protocols, $required[$name]) || array_diff_key($required[$name], $protocols)) {
				throw new InvalidArgumentException('Missing or unexpected port alias transport.');
			}
			foreach ($protocols as $intervals) {
				if (!is_array($intervals) || !array_is_list($intervals) || !$intervals || count($intervals) > AliasGraph::MAX_RESOLVED_MEMBERS) {
					throw new InvalidArgumentException('Invalid frozen port intervals.');
				}
				$total += count($intervals);
				if ($total > 2 * AliasGraph::MAX_RESOLVED_MEMBERS) {
					throw new InvalidArgumentException('Port aliases exceed the aggregate membership limit.');
				}
				$previous = -1;
				foreach ($intervals as $pair) {
					if (!is_array($pair) || !array_is_list($pair) || count($pair) !== 2
						|| !PortRange::validPort($pair[0]) || !PortRange::validPort($pair[1])
						|| $pair[0] > $pair[1] || $pair[0] <= $previous + 1) {
						throw new InvalidArgumentException('Frozen port intervals must be ordered, disjoint and canonical.');
					}
					$previous = $pair[1];
				}
			}
		}
	}
}
