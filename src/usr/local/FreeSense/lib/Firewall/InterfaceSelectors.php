<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use DOMDocument;
use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;

/**
 * Rule sources and destinations that follow an interface instead of naming literal addresses: `self` (any address of the
 * firewall), `network:<role>` (the networks of the interface) and `address:<role>` (its own address, without aliases).
 * A saved rule keeps the role; a compiled generation holds the native PF form for the device assigned at that moment, which
 * PF keeps current when the addresses change.
 */
final class InterfaceSelectors {
	private const string STORED = '/\A(network|address):(wan|lan|opt[1-9][0-9]{0,28})\z/';
	private const string NATIVE = '/\A\((?:self|[a-z][a-z0-9_.]{0,14}:(?:network|0))\)\z/';

	public static function stored(mixed $value): bool {
		return is_string($value) && ($value === 'self' || preg_match(self::STORED, $value) === 1);
	}

	public static function native(mixed $value): bool {
		return is_string($value) && preg_match(self::NATIVE, $value) === 1;
	}

	/** Rule records with every interface selector replaced by its native form; other values are returned unchanged. */
	public static function resolve(DOMDocument $doc, array $records): array {
		foreach ($records as $index => $record) {
			foreach (['source', 'destination'] as $side) {
				$value = is_array($record) ? ($record[$side] ?? null) : null;
				if (!self::stored($value)) {
					continue;
				}
				if ($value === 'self') {
					$records[$index][$side] = '(self)';
					continue;
				}
				preg_match(self::STORED, $value, $match);
				try {
					$device = InterfaceBinding::forRole($doc, $match[2])->device;
				} catch (InvalidArgumentException) {
					throw new InvalidArgumentException("A firewall rule refers to the {$match[2]} interface, which is not assigned.");
				}
				$records[$index][$side] = "($device:" . ($match[1] === 'network' ? 'network' : '0') . ')';
			}
		}
		return $records;
	}
}
