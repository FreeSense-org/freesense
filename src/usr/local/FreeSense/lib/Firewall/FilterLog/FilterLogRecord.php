<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\FilterLog;

use FreeSense\Network\IpLiteral;
use FreeSense\Network\Diagnostics\SnapshotCollector;

/** Project only typed firewall decision metadata from one complete native filterlog syslog record. */
final class FilterLogRecord {
	private const string BSD_TIME = '(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) {1,2}(?:0?[1-9]|[12][0-9]|3[01]) (?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]';
	private const string ISO_TIME = '[0-9]{4}-[01][0-9]-[0-3][0-9]T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]{1,9})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])';
	private const array PROTOCOLS = [1=>'icmp',6=>'tcp',17=>'udp',47=>'gre',50=>'esp',51=>'ah',58=>'icmpv6',132=>'sctp'];

	private static function number(string $text, int $max): ?int {
		return preg_match('/\A(?:0|[1-9][0-9]{0,9})\z/', $text) && (int)$text <= $max ? (int)$text : null;
	}

	public static function parse(string $line, ?array &$endpoints = null): ?array {
		if ($line === '' || strlen($line) > 8192 || preg_match('/[^\x20-\x7e]/', $line)) {
			return null;
		}
		$prefix = $line[0] === '<'
			? '/\A<[0-9]{1,3}>1 (' . self::ISO_TIME . ') \S+ filterlog \S+ \S+ \S+ /'
			: '/\A(' . self::BSD_TIME . ') \S+ filterlog(?:\[[0-9]+\])?: /';
		if (!preg_match($prefix, $line, $parts)) {
			return null;
		}
		$stamp = $parts[1];
		$validDate = $line[0] === '<' ? checkdate((int)substr($stamp, 5, 2), (int)substr($stamp, 8, 2), (int)substr($stamp, 0, 4))
			: checkdate(1 + intdiv(strpos('JanFebMarAprMayJunJulAugSepOctNovDec', substr($stamp, 0, 3)), 3), (int)substr($stamp, 4, 2), 2000);
		if (!$validDate) {
			return null;
		}
		$fields = explode(',', substr($line, strlen($parts[0])), 29);
		if (count($fields) < 17 || !in_array($fields[8], ['4','6'], true) || !SnapshotCollector::validDevice($fields[4])
			|| !in_array($fields[6], ['pass','block','reject'], true) || !in_array($fields[7], ['in','out'], true)
			|| !preg_match('/\A[a-zA-Z0-9][a-zA-Z0-9_ -]{0,39}\z/', $fields[5])
			|| self::number($fields[0], 4294967295) === null || self::number($fields[3], 4294967295) === null) {
			return null;
		}
		$ipv6 = $fields[8] === '6';
		$i = str_starts_with($fields[9], 'error=') ? 10 : 9;
		$next = self::number($fields[$i + ($ipv6 ? 4 : 6)] ?? '', 255);
		$sourceIndex = $i + ($ipv6 ? 6 : 9);
		$src = IpLiteral::parse($fields[$sourceIndex] ?? '');
		$dst = IpLiteral::parse($fields[$sourceIndex + 1] ?? '');
		if ($next === null || $src === null || $dst === null || $src->prefix !== null || $dst->prefix !== null
			|| $src->version() !== (int)$fields[8] || $dst->version() !== $src->version()) {
			return null;
		}
		$sourcePort = $destinationPort = null;
		$tcpFlags = '';
		$source = $src->selector();
		$destination = $dst->selector();
		if (in_array($next, [6,17,132], true)) {
			$p = $fields[$sourceIndex + 2] ?? '';
			$q = $fields[$sourceIndex + 3] ?? '';
			if ($p !== '' || $q !== '') {
				if (self::number($p, 65535) === null || self::number($q, 65535) === null) {
					return null;
				}
				$sourcePort = (int)$p;
				$destinationPort = (int)$q;
				$flags = $fields[$sourceIndex + 5] ?? '';
				if ($next === 6 && preg_match('/\A[FSRPAUEW]{1,8}\z/', $flags)) {
					$tcpFlags = $flags;
				}
				$source = $ipv6 ? "[$source]:$p" : "$source:$p";
				$destination = $ipv6 ? "[$destination]:$q" : "$destination:$q";
			}
		}
		$endpoints = ['source' => $src, 'destination' => $dst, 'sourcePort' => $sourcePort, 'destinationPort' => $destinationPort, 'tcpFlags' => $tcpFlags];
		return ['time'=>$parts[1], 'action'=>$fields[6] === 'reject' ? 'block' : $fields[6], 'direction'=>$fields[7],
			'interface'=>$fields[4], 'protocol'=>self::PROTOCOLS[$next] ?? (string)$next, 'family'=>$ipv6 ? 'inet6' : 'inet',
			'source'=>$source,'destination'=>$destination,'rule'=>$fields[0] === '4294967295' ? null : (int)$fields[0],
			'reason'=>$fields[5], 'tracker'=>$fields[3]];
	}
}
