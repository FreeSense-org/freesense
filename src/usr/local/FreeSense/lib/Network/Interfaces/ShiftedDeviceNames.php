<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use DOMDocument;
use DOMXPath;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use InvalidArgumentException;
use Throwable;

/**
 * FreeBSD numbers cards of one driver in the order it finds them, so a card that fails, is removed or lacks its driver moves
 * every later one down a number: the name of the management interface can then belong to the card that faces the internet.
 * That is possible exactly when the management device is present while an assigned device of the same driver with a higher
 * number is missing. Boot then opens nothing until the operator assigns the interfaces at the console.
 */
final class ShiftedDeviceNames {
	private const string CARD = '/\A([a-z]{2,8}?)([0-9]{1,3})(?:\.[0-9]{1,4}){0,2}\z/D';
	private const string VIRTUAL = '/\A(?:lo|pflog|pfsync|enc|gif|gre|bridge|lagg|vlan|tun|tap|wg|ovpn|ovpnc|ovpns|ipsec|ppp|pppoe|pptp|l2tp|stf|epair)\z/D';
	public const string MESSAGE = 'A network card is missing and the remaining cards of its driver may have taken other names. '
		. 'Everything is blocked until the interfaces are checked and assigned at the console (option 1).';

	/** @param list<string> $present the network devices of this system */
	public static function affects(DOMDocument $doc, array $present): bool {
		try {
			$management = ApplianceTopology::of($doc)->management($doc)->device;
		} catch (InvalidArgumentException) {
			return false;
		}
		$own = self::card($management);
		if ($own === null || !in_array(explode('.', $management)[0], $present, true)) {
			return false;
		}
		foreach ((new DOMXPath($doc))->query('/freesense/interfaces/*[enable]/if') as $node) {
			$device = trim($node->textContent);
			$card = self::card($device);
			if ($card !== null && $card[0] === $own[0] && $card[1] > $own[1] && !in_array(explode('.', $device)[0], $present, true)) {
				return true;
			}
		}
		return false;
	}

	/** The devices of this system, or null when they cannot be read (not on FreeBSD). */
	public static function present(): ?array {
		if (PHP_OS !== 'FreeBSD') {
			return null;
		}
		try {
			return array_map(strval(...), array_keys((new SnapshotCollector())->collect()->devices));
		} catch (Throwable) {
			return null;
		}
	}

	/** @return ?array{0: string, 1: int} driver and number of a physical card (or the parent of its VLAN) */
	private static function card(string $device): ?array {
		return preg_match(self::CARD, $device, $match) === 1 && preg_match(self::VIRTUAL, $match[1]) !== 1 ? [$match[1], (int)$match[2]] : null;
	}
}
