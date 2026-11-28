<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * The saved DHCPv6 server of one interface: /freesense/dhcpdv6/<role> with its additional pools and static mappings, in the pinned
 * 1.2 format. The caller holds the configuration writer lock for the change methods; each checks the edit revision first.
 */
final class Dhcp6Settings {
	public const int MAX_POOLS = 32;

	private static function record(DOMDocument $doc, string $role, bool $create): ?DOMElement {
		$path = new DOMXPath($doc);
		$section = $path->query('/freesense/dhcpdv6')->item(0);
		if ($section === null && $create) {
			$section = $doc->documentElement->appendChild($doc->createElement('dhcpdv6'));
		}
		$record = $section === null ? null : $path->query($role, $section)->item(0);
		if ($record === null && $create) {
			$record = $section->appendChild($doc->createElement($role));
		}
		return $record instanceof DOMElement ? $record : null;
	}

	private static function facts(DOMDocument $doc, string $role): array {
		return Dhcp6Interfaces::offered($doc)[$role] ?? throw new InvalidField('interface',
			'The DHCPv6 Server can only be enabled on interfaces configured with a static IPv6 address or Track Interface.');
	}

	/** The configured prefix of a static interface; null for a tracked one (its prefix is only known at runtime). */
	private static function configured(array $facts): ?Dhcp6Prefix {
		return $facts['mode'] === 'static' ? new Dhcp6Prefix($facts['role'], $facts['device'], $facts['address'], $facts['length'], false) : null;
	}

	public static function snapshot(DOMDocument $doc, string $role): array {
		$facts = self::facts($doc, $role);
		$record = self::record($doc, $role, false);
		$empty = $doc->createElement($role);
		$values = Dhcp6Fields::read($record ?? $empty, false);
		$pools = $mappings = [];
		foreach ($record === null ? [] : (new XmlEdit($record))->children('pool') as $index => $pool) {
			$pools[] = ['id' => $index] + Dhcp6Fields::read($pool, true);
		}
		foreach ($record === null ? [] : (new XmlEdit($record))->children('staticmap') as $index => $map) {
			$mappings[] = ['id' => $index] + Dhcp6StaticMapping::fromXml($map)->fields();
		}
		$prefix = self::configured($facts);
		return ['interface' => $role, 'label' => $facts['label'], 'device' => $facts['device'], 'mode' => $facts['mode'],
			'prefix' => $prefix?->network, 'tracks' => $facts['tracks'], 'values' => $values, 'pools' => $pools, 'mappings' => $mappings,
			'relayEnabled' => ServerRelayExclusion::relayEnabled($doc, 6),
			'revision' => self::revision($doc, $role)];
	}

	public static function revision(DOMDocument $doc, string $role): string {
		$record = self::record($doc, $role, false);
		return hash('sha256', json_encode([$record === null ? '' : $doc->saveXML($record), Dhcp6Interfaces::offered($doc)[$role] ?? null,
			ServerRelayExclusion::relayEnabled($doc, 6)], JSON_THROW_ON_ERROR));
	}

	private static function guard(DOMDocument $doc, string $role, string $revision): array {
		$facts = self::facts($doc, $role);
		if (!hash_equals(self::revision($doc, $role), $revision)) {
			throw new DomainException('The DHCPv6 settings of this interface changed. Refresh before saving.');
		}
		return $facts;
	}

	public static function saveInterface(DOMDocument $doc, string $role, string $revision, array $values): array {
		$facts = self::guard($doc, $role, $revision);
		$values = Dhcp6Fields::validate($values, false);
		if ($values['enabled']) {
			ServerRelayExclusion::requireNoRelay($doc, 6);
			if ($values['rangeFrom'] === '') {
				throw new InvalidField('rangeFrom', 'A valid range must be specified.');
			}
		}
		$record = self::record($doc, $role, true);
		self::checkRange($facts, $values, 'rangeFrom', 'rangeTo');
		$ranges = [];
		foreach ((new XmlEdit($record))->children('pool') as $pool) {
			$ranges[] = Dhcp6Fields::read($pool, true);
		}
		self::checkOverlap($values, $ranges, 'The specified range must not be within the range configured on another DHCPv6 pool for this interface.');
		self::checkMappingsOutside($record, [$values, ...$ranges]);
		Dhcp6Fields::write($record, $values, false);
		return self::snapshot($doc, $role);
	}

	/** Add ($index null), replace or (values null) remove an additional address pool. */
	public static function changePool(DOMDocument $doc, string $role, string $revision, ?int $index, ?array $values): array {
		$facts = self::guard($doc, $role, $revision);
		$record = self::record($doc, $role, $values !== null);
		$pools = $record === null ? [] : (new XmlEdit($record))->children('pool');
		if ($index !== null && !isset($pools[$index])) {
			throw new InvalidField('id', 'The selected pool no longer exists.');
		}
		if ($values === null) {
			if ($index === null) {
				throw new InvalidField('id', 'Choose a pool to remove.');
			}
			$pools[$index]->remove();
			return self::snapshot($doc, $role);
		}
		if ($index === null && count($pools) >= self::MAX_POOLS) {
			throw new InvalidField('rangeFrom', 'The additional pool limit has been reached.');
		}
		$values = Dhcp6Fields::validate($values, true);
		if ($values['rangeFrom'] === '') {
			throw new InvalidField('rangeFrom', 'A valid range must be specified.');
		}
		self::checkRange($facts, $values, 'rangeFrom', 'rangeTo');
		$primary = Dhcp6Fields::read($record, false);
		$others = [];
		foreach ($pools as $i => $pool) {
			if ($i !== $index) {
				$others[] = Dhcp6Fields::read($pool, true);
			}
		}
		self::checkOverlap($values, $primary['rangeFrom'] === '' ? [] : [$primary], 'The specified range must not be within the primary DHCPv6 address pool for this interface.');
		self::checkOverlap($values, $others, 'The specified range must not be within the range configured on another DHCPv6 pool for this interface.');
		self::checkMappingsOutside($record, [$values]);
		$node = $index === null ? $record->appendChild($doc->createElement('pool')) : $pools[$index];
		Dhcp6Fields::write($node, $values, true);
		return self::snapshot($doc, $role);
	}

	public static function changeMapping(DOMDocument $doc, string $role, string $revision, ?int $index, ?array $values): array {
		$facts = self::guard($doc, $role, $revision);
		$record = self::record($doc, $role, $values !== null);
		$maps = $record === null ? [] : (new XmlEdit($record))->children('staticmap');
		if ($index !== null && !isset($maps[$index])) {
			throw new InvalidField('id', 'The selected mapping no longer exists.');
		}
		if ($values === null) {
			if ($index === null) {
				throw new InvalidField('id', 'Choose a mapping to remove.');
			}
			$maps[$index]->remove();
			return self::snapshot($doc, $role) + ['id' => $index];
		}
		if ($index === null && count($maps) >= Dhcp6StaticMapping::MAX_ROWS) {
			throw new InvalidField('duid', 'The static mapping limit of this interface has been reached.');
		}
		$row = Dhcp6StaticMapping::fromFields($values);
		if ($row->address !== '' && !Dhcp6Prefix::acceptsStored($row->address, $facts['mode'] === 'track6', self::configured($facts))) {
			throw new InvalidField('address', $facts['mode'] === 'track6'
				? 'The prefix (upper 64 bits) must be zero. Use the form ::x:x:x:x'
				: 'The IPv6 address must be on the subnet of this interface.');
		}
		foreach ($maps as $i => $map) {
			if ($i === $index) {
				continue;
			}
			$other = Dhcp6StaticMapping::fromXml($map);
			if ($other->duid === $row->duid || ($row->hostname !== '' && $other->hostname === $row->hostname)
				|| ($row->address !== '' && $other->address !== '' && inet_pton($other->address) === inet_pton($row->address))) {
				throw new InvalidField('duid', 'This Hostname, IP or DUID already exists.');
			}
		}
		if ($row->address !== '') {
			$ranges = [Dhcp6Fields::read($record, false)];
			foreach ((new XmlEdit($record))->children('pool') as $pool) {
				$ranges[] = Dhcp6Fields::read($pool, true);
			}
			foreach ($ranges as $range) {
				if ($range['rangeFrom'] !== '' && self::inRange($row->address, $range['rangeFrom'], $range['rangeTo'])) {
					throw new InvalidField('address', 'The IPv6 address must be outside the dynamic address pools.');
				}
			}
		}
		if ($index === null) {
			$created = $doc->createElement('staticmap');
			$record->appendChild($created);
			$row->write($created);
			$index = count($maps);
		} else {
			$row->write($maps[$index]);
		}
		return self::snapshot($doc, $role) + ['id' => $index];
	}

	private static function checkRange(array $facts, array $values, string $from, string $to): void {
		if ($values[$from] === '') {
			return;
		}
		$tracked = $facts['mode'] === 'track6';
		foreach ([$from, $to] as $name) {
			if (!Dhcp6Prefix::acceptsStored($values[$name], $tracked, self::configured($facts))) {
				throw new InvalidField($name, $tracked ? 'The prefix (upper 64 bits) must be zero. Use the form ::x:x:x:x'
					: 'The specified range lies outside of the current subnet.');
			}
		}
	}

	private static function checkOverlap(array $values, array $ranges, string $message): void {
		if ($values['rangeFrom'] === '') {
			return;
		}
		foreach ($ranges as $range) {
			if ($range['rangeFrom'] === '' || $range['rangeTo'] === '') {
				continue;
			}
			if (self::inRange($values['rangeFrom'], $range['rangeFrom'], $range['rangeTo']) || self::inRange($values['rangeTo'], $range['rangeFrom'], $range['rangeTo'])
				|| self::inRange($range['rangeFrom'], $values['rangeFrom'], $values['rangeTo'])) {
				throw new InvalidField('rangeFrom', $message);
			}
		}
	}

	private static function checkMappingsOutside(DOMElement $record, array $ranges): void {
		foreach ((new XmlEdit($record))->children('staticmap') as $map) {
			$address = Dhcp6Fields::scalar($map, 'ipaddrv6') ?? '';
			if (IpLiteral::parse($address)?->version() !== 6) {
				continue;
			}
			foreach ($ranges as $range) {
				if ($range['rangeFrom'] !== '' && self::inRange($address, $range['rangeFrom'], $range['rangeTo'])) {
					throw new InvalidField('rangeFrom', 'The DHCP range cannot overlap any static DHCP mappings.');
				}
			}
		}
	}

	public static function inRange(string $address, string $from, string $to): bool {
		$value = @inet_pton($address);
		$low = @inet_pton($from);
		$high = @inet_pton($to);
		if ($value === false || $low === false || $high === false || strlen($value) !== strlen($low) || strlen($low) !== strlen($high)) {
			return false;
		}
		return strcmp($value, $low) >= 0 && strcmp($value, $high) <= 0;
	}

	/** @return list<string> roles with a saved, enabled DHCPv6 record on an offered interface, in configuration order */
	public static function enabledRoles(DOMDocument $doc): array {
		$offered = Dhcp6Interfaces::offered($doc);
		$roles = [];
		foreach ((new DOMXPath($doc))->query('/freesense/dhcpdv6/*') as $record) {
			if ($record instanceof DOMElement && isset($offered[$record->tagName]) && Dhcp6Fields::scalar($record, 'enable') !== null) {
				$roles[] = $record->tagName;
			}
		}
		return $roles;
	}

	public static function element(DOMDocument $doc, string $role): ?DOMElement {
		if (!preg_match('/\A(?:lan|opt[1-9][0-9]{0,28})\z/', $role)) {
			throw new InvalidArgumentException('Unknown DHCPv6 interface.');
		}
		return self::record($doc, $role, false);
	}
}
