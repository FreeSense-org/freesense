<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\FilterLog;

use UnexpectedValueException;

/** Extract allowlisted IP and transport metadata. Payload and IP options never leave the snapshot. */
final class FilterLogIp {
	public static function fields(int $family, string $ip, int $wire): array {
		if ($ip === '' || ord($ip[0]) >> 4 !== $family) {
			throw new UnexpectedValueException('PFLOG family differs from the IP header.');
		}
		return match ($family) {
			4 => self::ipv4($ip, $wire), 6 => self::ipv6($ip, $wire),
			default => throw new UnexpectedValueException('Unsupported IP version.')
		};
	}

	private static function ipv4(string $ip, int $wire): array {
		if (strlen($ip) < 20) {
			throw new UnexpectedValueException('Short IPv4 header.');
		}
		$header = (ord($ip[0]) & 15) * 4;
		[$length, $id, $fragment] = array_values(unpack('n3', $ip, 2));
		if ($header < 20 || $header > $length || $length > $wire) {
			throw new UnexpectedValueException('Invalid IPv4 length.');
		}
		$offset = ($fragment & 8191) * 8;
		$flags = [];
		foreach ([0x8000 => 'rsvd', 0x4000 => 'DF', 0x2000 => 'MF'] as $mask => $name) {
			if ($fragment & $mask) {
				$flags[] = $name;
			}
		}
		$tos = ord($ip[1]);
		$proto = ord($ip[9]);
		$meta = [sprintf('0x%02x', $tos & 252), ['', 'ECT(1)', 'ECT(0)', 'CE'][$tos & 3], ord($ip[8]),
			$id, $offset, implode('+', $flags) ?: 'none', $proto, self::protocol($proto), $length,
			inet_ntop(substr($ip, 12, 4)), inet_ntop(substr($ip, 16, 4))];
		$remaining = $length - $header;
		return [...$meta, ...self::transport($proto, $offset > 0 ? '' : substr($ip, $header, $remaining),
			$remaining, ($fragment & 0x2000) !== 0)];
	}

	private static function ipv6(string $ip, int $wire): array {
		if (strlen($ip) < 40) {
			throw new UnexpectedValueException('Short IPv6 header.');
		}
		$word = unpack('N', $ip)[1];
		$length = unpack('n', $ip, 4)[1];
		if ($length + 40 > $wire) {
			throw new UnexpectedValueException('Invalid IPv6 length.');
		}
		$end = min(strlen($ip), $length + 40);
		$proto = ord($ip[6]);
		$offset = 40;
		$moreFragments = false;
		for ($i = 0; in_array($proto, [0, 43, 44, 51, 60], true); ++$i) {
			if ($i === 8 || $end - $offset < 2) {
				$offset = $end;
				break;
			}
			$units = ord($ip[$offset + 1]);
			$size = match ($proto) { 44 => 8, 51 => ($units + 2) * 4, default => ($units + 1) * 8 };
			if ($size > $end - $offset) {
				$offset = $end;
				break;
			}
			$fragment = $proto === 44 ? unpack('n', $ip, $offset + 2)[1] : 0;
			$moreFragments = $moreFragments || ($fragment & 1) !== 0;
			$proto = ord($ip[$offset]);
			$offset += $size;
			if (($fragment & 0xfff8) !== 0) {
				$offset = $end;
				break;
			}
		}
		$meta = [sprintf('0x%02x', ($word >> 20) & 255), sprintf('0x%05x', $word & 0xfffff),
			ord($ip[7]), self::protocol($proto), $proto, $length, inet_ntop(substr($ip, 8, 16)),
			inet_ntop(substr($ip, 24, 16))];
		return [...$meta, ...self::transport($proto, substr($ip, $offset, $end - $offset), 40 + $length - $offset, $moreFragments)];
	}

	public static function protocol(int $proto): string {
		return match ($proto) {
			1 => 'icmp', 6 => 'tcp', 17 => 'udp', 47 => 'gre', 50 => 'esp', 51 => 'ah',
			58 => 'ipv6-icmp', 59 => 'none', 89 => 'ospf', 132 => 'sctp', default => 'proto-' . $proto
		};
	}

	private static function transport(int $proto, string $data, int $remaining, bool $moreFragments): array {
		if (in_array($proto, [6, 17, 132], true)) {
			$header = null;
			$minimum = match ($proto) { 6 => 20, 17 => 8, 132 => 12 };
			if (strlen($data) < $minimum) {
				return ['', ''];
			}
			if ($proto === 6) {
				$header = (ord($data[12]) >> 4) * 4;
				if ($header < $minimum || $header > strlen($data)) {
					return ['', ''];
				}
			}
			[$source, $dest] = array_values(unpack('n2', $data));
			if ($proto === 17) {
				$len = unpack('n', $data, 4)[1];
				return $len >= 8 && ($moreFragments || $len <= $remaining) ? [$source, $dest, $len - 8] : ['', ''];
			}
			if ($header !== null) {
				$bits = ord($data[13]);
				$flags = '';
				foreach (str_split('FSRPAUEW') as $shift => $flag) {
					if ($bits & (1 << $shift)) $flags .= $flag;
				}
				return [$source, $dest, $remaining - $header, $flags];
			}
			return [$source, $dest];
		}
		if (!in_array($proto, [1, 58], true) || strlen($data) < 4) {
			return [];
		}
		$type = ord($data[0]);
		$code = ord($data[1]);
		$echo = $proto === 1 ? [8 => 'request', 0 => 'reply'] : [128 => 'request', 129 => 'reply'];
		if ($code === 0 && isset($echo[$type]) && strlen($data) >= 8) {
			return [$echo[$type], ...array_values(unpack('n2', $data, 4))];
		}
		return [$type, $code];
	}
}
