<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Diagnostics;

use FreeSense\Firewall\PfNumber;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use RuntimeException;

/**
 * Project one kernel PF state (the helper's pf-states row) onto the operator's read-only fields, laid out as pfctl -vvs states
 * lays it out: the primary side is the wire key of an outbound state and the stack key of an inbound one, and the other key
 * is the original shown in parentheses when it differs.
 */
final class NativeStateRecord {
	private const array TCP = ['CLOSED', 'LISTEN', 'SYN_SENT', 'SYN_RCVD', 'ESTABLISHED', 'CLOSE_WAIT', 'FIN_WAIT_1', 'CLOSING', 'LAST_ACK', 'FIN_WAIT_2', 'TIME_WAIT'];
	private const array LOOSE = ['NO_TRAFFIC', 'SINGLE', 'MULTIPLE'];
	private const array PROTOCOLS = [1 => 'icmp', 2 => 'igmp', 4 => 'ipencap', 6 => 'tcp', 17 => 'udp', 41 => 'ipv6', 46 => 'rsvp', 47 => 'gre', 50 => 'esp',
		51 => 'ah', 58 => 'ipv6-icmp', 89 => 'ospf', 103 => 'pim', 112 => 'carp', 115 => 'l2tp', 132 => 'sctp'];

	/** @param array<string,mixed> $row */
	public static function fromFact(array $row): array {
		$family = $row['family'] ?? null;
		$direction = $row['direction'] ?? null;
		$protocol = $row['protocol'] ?? null;
		if (!in_array($family, ['inet', 'inet6'], true) || !in_array($direction, ['in', 'out'], true) || !is_int($protocol) || $protocol < 0 || $protocol > 255
			|| !is_string($row['interface'] ?? null) || !is_array($row['wire'] ?? null) || !is_array($row['stack'] ?? null)
			|| !is_int($row['source_state'] ?? null) || !is_int($row['destination_state'] ?? null) || !is_int($row['age'] ?? null) || !is_int($row['expires'] ?? null)
			|| !is_array($row['packets'] ?? null) || count($row['packets']) !== 2 || !is_array($row['bytes'] ?? null) || count($row['bytes']) !== 2) {
			throw new RuntimeException('The native state row is unreadable.');
		}
		$interface = $row['interface'] === '' ? 'all' : $row['interface'];
		if (!SnapshotCollector::validDevice($interface)) {
			throw new RuntimeException('The native state interface is unreadable.');
		}
		$outbound = $direction === 'out';
		$primary = self::key($outbound ? $row['wire'] : $row['stack'], $family);
		$other = self::key($outbound ? $row['stack'] : $row['wire'], $family);
		if ($protocol === 1 || $protocol === 58) {
			// pfctl copies the echo identifier so that it never counts as a translation.
			if ($outbound) {
				$other[0][1] = $primary[0][1];
			} else {
				$other[1][1] = $primary[1][1];
			}
		}
		$side = static fn(int $index): array => [self::endpoint($primary[$index], $family),
			$primary[$index] === $other[$index] ? null : self::endpoint($other[$index], $family)];
		[$left, $leftOriginal] = $side(1);
		[$right, $rightOriginal] = $side(0);
		[$source, $sourceOriginal, $destination, $destinationOriginal] = $outbound ? [$left, $leftOriginal, $right, $rightOriginal] : [$right, $rightOriginal, $left, $leftOriginal];
		[$a, $b] = $outbound ? [$row['source_state'], $row['destination_state']] : [$row['destination_state'], $row['source_state']];
		$rule = $row['rule'] ?? null;
		if ($rule !== null && (!is_int($rule) || $rule < 0)) {
			throw new RuntimeException('The native state rule number is unreadable.');
		}
		return ['interface' => $interface, 'original_interface' => null, 'family' => $family, 'protocol' => self::PROTOCOLS[$protocol] ?? (string)$protocol,
			'direction' => $direction, 'source' => $source, 'destination' => $destination, 'original_source' => $sourceOriginal,
			'original_destination' => $destinationOriginal, 'state' => self::state($protocol, $a, $b), 'rule' => $rule === 4294967295 ? null : $rule,
			'age' => $row['age'], 'expires' => $row['expires'], 'packets_in' => PfNumber::text($row['packets'][0]), 'packets_out' => PfNumber::text($row['packets'][1]),
			'bytes_in' => PfNumber::text($row['bytes'][0]), 'bytes_out' => PfNumber::text($row['bytes'][1])];
	}

	/** @return array{0:array{0:string,1:int},1:array{0:string,1:int}} address and port of both ends */
	private static function key(array $key, string $family): array {
		$ends = [];
		foreach ([0, 1] as $i) {
			$address = $key["address$i"] ?? null;
			$port = $key["port$i"] ?? null;
			$parsed = is_string($address) ? IpLiteral::parse($address) : null;
			if ($parsed === null || $parsed->prefix !== null || ($parsed->version() === 6) !== ($family === 'inet6') || !is_int($port) || $port < 0 || $port > 65535) {
				throw new RuntimeException('The native state endpoint is unreadable.');
			}
			$ends[$i] = [$address, $port];
		}
		return $ends;
	}

	private static function endpoint(array $end, string $family): string {
		[$address, $port] = $end;
		return $port === 0 ? $address : ($family === 'inet6' ? "[$address]:$port" : "$address:$port");
	}

	private static function state(int $protocol, int $source, int $destination): string {
		if ($protocol === 6) {
			if ($source <= 10 && $destination <= 10) {
				return self::TCP[$source] . ':' . self::TCP[$destination];
			}
			return match (true) {
				$source === 11 || $destination === 11 => 'PROXY:SRC',
				$source === 12 || $destination === 12 => 'PROXY:DST',
				default => "<BAD STATE LEVELS $source:$destination>",
			};
		}
		if ($protocol !== 1 && $protocol !== 58 && $source <= 2 && $destination <= 2) {
			return self::LOOSE[$source] . ':' . self::LOOSE[$destination];
		}
		return "$source:$destination";
	}
}
