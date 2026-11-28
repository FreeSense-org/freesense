<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

/**
 * Phase 2 network identities (`localid`, `remoteid`, `natlocalid`: type address, network, none, mobile or an interface name
 * such as `lan`) as traffic selectors, following the pinned ipsec_idinfo_to_cidr() and ipsec_idinfo_to_text().
 */
final class Selectors {
	/** @param array<string,mixed> $id */
	public static function cidr(array $id, bool $addressBits, string $mode, IpsecHost $host): string {
		$type = IpsecSection::str($id, 'type');
		$address = IpsecSection::str($id, 'address');
		switch ($type) {
			case 'address':
				if (!$addressBits) {
					return $address;
				}
				$v6 = filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
				return $address . match (true) {
					$mode === 'tunnel6' => '/128',
					$mode === 'vti' && !$v6 => '/30',
					$mode === 'vti' && $v6 => '/64',
					default => '/32',
				};
			case 'network':
				return $address . '/' . IpsecSection::str($id, 'netbits');
			case 'none':
			case 'mobile':
				return '0.0.0.0/0';
			case '':
				return '';
			default:
				$mode = $mode !== '' ? $mode : IpsecSection::str($id, 'mode');
				return $host->subnet($type, $mode === 'tunnel6' ? 'inet6' : 'inet');
		}
	}

	/** @param array<string,mixed> $id */
	public static function text(array $id): string {
		$type = IpsecSection::str($id, 'type');
		return match ($type) {
			'address' => IpsecSection::str($id, 'address'),
			'network' => IpsecSection::str($id, 'address') . '/' . IpsecSection::str($id, 'netbits'),
			'mobile' => 'Mobile Client',
			'none' => 'None',
			default => preg_match('/\A(.+)ip\z/', $type, $m) === 1 ? strtoupper($m[1]) . ' address' : strtoupper($type) . ' subnet',
		};
	}

	/** Whether an IP address lies inside `network/bits` (same family only). */
	public static function contains(string $cidr, string $ip): bool {
		$parts = explode('/', $cidr, 2);
		if (count($parts) !== 2 || !ctype_digit($parts[1])) {
			return false;
		}
		$net = @inet_pton($parts[0]);
		$addr = @inet_pton($ip);
		if ($net === false || $addr === false || strlen($net) !== strlen($addr)) {
			return false;
		}
		$bits = (int)$parts[1];
		if ($bits > strlen($net) * 8) {
			return false;
		}
		$bytes = intdiv($bits, 8);
		if (substr($net, 0, $bytes) !== substr($addr, 0, $bytes)) {
			return false;
		}
		$rest = $bits % 8;
		if ($rest === 0) {
			return true;
		}
		$mask = (0xff << (8 - $rest)) & 0xff;
		return (ord($net[$bytes]) & $mask) === (ord($addr[$bytes]) & $mask);
	}

	public static function isSubnet(string $value): bool {
		$parts = explode('/', $value, 2);
		if (count($parts) !== 2 || !ctype_digit($parts[1]) || filter_var($parts[0], FILTER_VALIDATE_IP) === false) {
			return false;
		}
		return (int)$parts[1] <= (str_contains($parts[0], ':') ? 128 : 32);
	}
}
