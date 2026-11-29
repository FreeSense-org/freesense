<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Devices;

use DOMDocument;
use DOMXPath;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\VirtualIp\VirtualIp;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * Where a tunnel is sent from: an assigned interface, or a virtual IP on one (`_vip<uniqid>`), as the pinned parent select
 * stores it. The local address of the tunnel is that interface's (or virtual IP's) address of the family.
 */
final class TunnelEndpoint {
	/** @return array<string,string> parent selection => label */
	public static function choices(DOMDocument $doc): array {
		$path = new DOMXPath($doc);
		$choices = [];
		foreach (InterfaceBinding::allocation($doc)['assignments'] as $row) {
			if ($row['device'] !== null && $row['enabled']) {
				$descr = trim($path->evaluate("string(/freesense/interfaces/{$row['role']}/descr)"));
				$choices[$row['role']] = $descr !== '' ? $descr : strtoupper($row['role']);
			}
		}
		foreach (VirtualIps::choices($doc) as $id => $vip) {
			$choices[VirtualIp::PARENT . $id] = $vip['address'] . (($vip['description'] ?? '') !== '' ? " ({$vip['description']})" : '');
		}
		return $choices;
	}

	/** The device of a parent selection, null when it is not (or no longer) usable. */
	public static function device(DOMDocument $doc, string $parent): ?string {
		$role = $parent;
		if (($id = VirtualIp::parentId($parent)) !== null) {
			$role = (string)(VirtualIps::choices($doc)[$id]['role'] ?? '');
		}
		try {
			return InterfaceBinding::forRole($doc, $role)->device;
		} catch (InvalidArgumentException) {
			return null;
		}
	}

	/** The local address of one family: the virtual IP, the saved static address, or what the device holds now. */
	public static function address(DOMDocument $doc, array $observed, string $parent, bool $v6): ?string {
		if (($id = VirtualIp::parentId($parent)) !== null) {
			$address = (string)(VirtualIps::choices($doc)[$id]['address'] ?? '');
			return $address !== '' && str_contains($address, ':') === $v6 ? $address : null;
		}
		try {
			$saved = trim(InterfaceBinding::forRole($doc, $parent)->field($v6 ? 'ipaddrv6' : 'ipaddr') ?? '');
		} catch (InvalidArgumentException) {
			return null;
		}
		if (IpLiteral::parse($saved)?->version() === ($v6 ? 6 : 4)) {
			return $saved;
		}
		foreach ($observed[self::device($doc, $parent) ?? '']['inet' . ($v6 ? '6' : '')] ?? [] as $entry) {
			if (!$v6 || (!str_starts_with(strtolower($entry['address']), 'fe80') && ($entry['flags'] ?? []) === [])) {
				return $entry['address'];
			}
		}
		return null;
	}

	/** Whether the parent can ever have an address of the family: addressed statically or dynamically. */
	public static function hasFamily(DOMDocument $doc, array $observed, string $parent, bool $v6): bool {
		if (self::address($doc, $observed, $parent, $v6) !== null) {
			return true;
		}
		try {
			$mode = VirtualIp::parentId($parent) === null ? trim(InterfaceBinding::forRole($doc, $parent)->field($v6 ? 'ipaddrv6' : 'ipaddr') ?? '') : '';
		} catch (InvalidArgumentException) {
			return false;
		}
		return $mode !== '' && $mode !== 'none';
	}

	public static function parent(array $values, DOMDocument $doc): string {
		$parent = DeviceFields::text($values, 'if');
		if (!isset(self::choices($doc)[$parent])) {
			throw new InvalidField('if', 'A valid parent interface must be selected.');
		}
		return $parent;
	}

	/** A canonical host address of the family (null: either). */
	public static function host(array $values, string $field, string $message, ?bool $v6 = null): string {
		$text = DeviceFields::text($values, $field);
		$binary = $text !== '' && !str_contains($text, '/') ? @inet_pton($text) : false;
		if ($binary === false || ($v6 !== null && (strlen($binary) === 16) !== $v6)) {
			throw new InvalidField($field, $message);
		}
		return (string)inet_ntop($binary);
	}

	public static function mask(int $bits): string {
		return long2ip((0xffffffff << (32 - $bits)) & 0xffffffff);
	}
}
