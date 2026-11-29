<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Devices;

use DOMDocument;
use FreeSense\Validation\InvalidField;

/** Rules several kinds share: parent ports, tags, bounded integers and device names. */
final class DeviceFields {
	/** Longest interface name the kernel accepts. */
	public const int NAME_MAX = 15;

	/** Ethernet devices that can carry VLANs: hardware ports, LAGGs and VXLANs, never a LAGG member. @return list<string> */
	public static function ethernetPorts(DOMDocument $doc, array $observed): array {
		$members = DeviceCatalog::members($doc);
		$ports = [];
		foreach (array_keys($observed + DeviceCatalog::configured($doc)) as $name) {
			$name = (string)$name;
			$virtual = preg_match('/\A(?:lo|enc|pflog|pfsync|pflow|tun|tap|ovpn[cs]|ipsec|gif|gre|bridge|wg|tun_wg|epair|ppp|pppoe|pptp|l2tp)[0-9]|_stf\z|\./', $name) === 1;
			$ethernet = isset($observed[$name]['mac']) || preg_match('/\A(?:lagg|vxlan)[0-9]+\z/', $name) === 1;
			if (!$virtual && $ethernet && !in_array($name, $members, true)) {
				$ports[] = $name;
			}
		}
		natsort($ports);
		return array_values($ports);
	}

	/** A required one line string of the command schema. */
	public static function line(string $label, int $max = 64): array {
		return ['type' => 'string', 'required' => true, 'maxBytes' => $max, 'format' => 'printableLine', 'label' => $label];
	}

	public static function flag(string $label): array {
		return ['type' => 'boolean', 'required' => true, 'label' => $label];
	}

	public static function options(string $label, array $choices): array {
		return ['type' => 'enum', 'required' => true, 'choices' => array_map('strval', array_keys($choices)), 'label' => $label];
	}

	public static function description(): array {
		return self::line('Description', 255);
	}

	/** @return list<array{string,string}> */
	public static function pairs(array $choices): array {
		return array_map(static fn(int|string $value, string $label): array => [(string)$value, $label], array_keys($choices), array_values($choices));
	}

	/** Port choices as `name (MAC or device)`, like the pinned selects. @return list<array{string,string}> */
	public static function portChoices(array $ports, DOMDocument $doc, array $observed): array {
		$labels = DeviceCatalog::configured($doc);
		return array_map(static function (string $name) use ($labels, $observed): array {
			$detail = $observed[$name]['mac'] ?? ($labels[$name] ?? '');
			return [$name, $detail === '' ? $name : "$name ($detail)"];
		}, $ports);
	}

	public static function text(array $values, string $field): string {
		return trim((string)($values[$field] ?? ''));
	}

	public static function integer(array $values, string $field, int $min, int $max, string $message, bool $optional = false): string {
		$value = self::text($values, $field);
		if ($value === '' && $optional) {
			return '';
		}
		if (preg_match('/\A(?:0|[1-9][0-9]{0,9})\z/', $value) !== 1 || (int)$value < $min || (int)$value > $max) {
			throw new InvalidField($field, $message);
		}
		return $value;
	}

	public static function choice(array $values, string $field, array $choices, string $message): string {
		$value = self::text($values, $field);
		if (!in_array($value, array_map('strval', $choices), true)) {
			throw new InvalidField($field, $message);
		}
		return $value;
	}

	/** The lowest name `<prefix>N` that no record and no existing device has. */
	public static function nextName(string $prefix, array $taken): string {
		for ($unit = 0; ; $unit++) {
			if (!in_array($prefix . $unit, $taken, true)) {
				return $prefix . $unit;
			}
		}
	}
}
