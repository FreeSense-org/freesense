<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Network\Interfaces;

/* Negotiated link information, distinct from the administrator's selected media. */
final readonly class LinkMedia {
	private function __construct(public array $fields) {}

	public static function decode(string $line, ?int $baudrate): self {
		$line = trim($line);
		$prefix = match (true) {
			str_starts_with($line, 'IEEE 802.11 Wireless Ethernet') => 'IEEE 802.11 Wireless Ethernet',
			str_starts_with($line, 'Ethernet') => 'Ethernet',
			default => '',
		};
		$kind = match ($prefix) {
			'' => 'other', 'Ethernet' => 'ethernet', default => 'wireless',
		};
		$configured = trim(substr($line, strlen($prefix)));
		$negotiated = '';
		if (preg_match('/^(.*?)\s*\((.*)\)$/', $configured, $parts)) {
			$configured = trim($parts[1]);
			$negotiated = trim($parts[2]);
		} elseif (!str_starts_with(strtolower($configured), 'autoselect')) {
			$negotiated = $configured;
		}
		$speed = null;
		$duplex = null;
		$flow = null;
		if ($kind !== 'wireless') {
			if (preg_match('/^(\d+(?:\.\d+)?)(g?)base/i', $negotiated, $rate)) {
				$speed = (int)round((float)$rate[1] * ($rate[2] === '' ? 1 : 1000));
			} elseif ($baudrate) {
				$speed = (int)round($baudrate / 1_000_000);
			}
			if (preg_match('/<([^>]*)>/', $negotiated, $match)) {
				$options = array_flip(array_map('trim', explode(',', strtolower($match[1]))));
				$duplex = match (true) {
					isset($options['full-duplex']) => 'full',
					isset($options['half-duplex']) => 'half',
					default => null,
				};
				$rx = isset($options['flowcontrol']) || isset($options['rxpause']);
				$tx = isset($options['flowcontrol']) || isset($options['txpause']);
				if ($rx || $tx) {
					$flow = ['rx' => $rx, 'tx' => $tx];
				}
			}
		}
		return new self(['kind' => $kind, 'selected' => $configured, 'active' => $negotiated,
			'autoneg' => str_starts_with(strtolower($configured), 'autoselect'),
			'speed_mbps' => $speed, 'duplex' => $duplex, 'flowcontrol' => $flow]);
	}
}
