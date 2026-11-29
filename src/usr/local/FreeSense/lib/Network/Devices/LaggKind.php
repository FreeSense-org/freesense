<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Devices;

use DOMDocument;
use DOMXPath;
use FreeSense\Validation\InvalidField;

/**
 * Interfaces > LAGGs: `laggs/lagg` entries with members (comma list), descr, laggif, proto and, by protocol,
 * failovermaster, lacptimeout and lagghash.
 */
final readonly class LaggKind implements DeviceKind {
	public const array PROTOCOLS = ['none' => 'NONE', 'lacp' => 'LACP', 'failover' => 'FAILOVER', 'loadbalance' => 'LOADBALANCE', 'roundrobin' => 'ROUNDROBIN'];
	public const array HASHES = ['l2,l3,l4' => 'Layer 2/3/4 (default)', 'l2' => 'Layer 2 (MAC Address)', 'l3' => 'Layer 3 (IP Address)',
		'l4' => 'Layer 4 (Port Number)', 'l2,l3' => 'Layer 2/3 (MAC + IP)', 'l2,l4' => 'Layer 2/4 (MAC + Port)', 'l3,l4' => 'Layer 3/4 (IP + Port)'];
	private const array TIMEOUTS = ['slow' => 'Slow (default)', 'fast' => 'Fast'];

	public function key(): string {
		return 'lagg';
	}

	public function path(): array {
		return ['laggs', 'lagg'];
	}

	/** @return list<string> */
	public static function ports(array $record): array {
		return array_values(array_filter(array_map('trim', explode(',', (string)($record['members'] ?? '')))));
	}

	public function names(array $record): array {
		return [(string)($record['laggif'] ?? '')];
	}

	/** Members are kept in use through DeviceCatalog::members(); the ones another entry creates must exist first. */
	public function parents(array $record, DOMDocument $doc): array {
		return self::ports($record);
	}

	public function label(string $name, array $record): string {
		$descr = (string)($record['descr'] ?? '');
		return strtoupper($name) . ' (' . implode(', ', self::ports($record)) . ')' . ($descr === '' ? '' : " - $descr");
	}

	/** Ports a LAGG can take: not a LAGG, not assigned and not in another LAGG (the members of the edited one stay). */
	public static function available(?array $previous, DOMDocument $doc, array $observed): array {
		$assigned = [];
		foreach ((new DOMXPath($doc))->query('/freesense/interfaces/*/*[self::if or self::device]') as $node) {
			$assigned[] = trim($node->textContent);
		}
		$own = $previous === null ? [] : self::ports($previous);
		$ports = [...$own, ...DeviceFields::ethernetPorts($doc, $observed)];
		return array_values(array_unique(array_filter($ports,
			static fn(string $port): bool => !str_starts_with($port, 'lagg') && !in_array($port, $assigned, true))));
	}

	public function record(array $values, ?array $previous, array $others, DOMDocument $doc, array $observed): array {
		$members = array_values(array_unique(array_filter(array_map('strval', (array)($values['members'] ?? [])))));
		$available = self::available($previous, $doc, $observed);
		if ($members === []) {
			throw new InvalidField('members', 'Member interfaces are required.');
		}
		foreach ($members as $member) {
			if (!in_array($member, $available, true)) {
				throw new InvalidField('members', "Interface supplied as member ($member) is invalid.");
			}
		}
		$proto = DeviceFields::choice($values, 'proto', array_keys(self::PROTOCOLS), 'Protocol supplied is invalid.');
		$name = (string)($previous['laggif'] ?? '');
		if ($name === '') {
			$name = DeviceFields::nextName('lagg', [...array_map(static fn(array $other): string => (string)($other['laggif'] ?? ''), $others),
				...array_keys($observed)]);
		}
		$record = ['members' => implode(',', $members), 'descr' => DeviceFields::text($values, 'descr'), 'laggif' => $name, 'proto' => $proto];
		if ($proto === 'failover') {
			$master = DeviceFields::text($values, 'failovermaster') ?: 'auto';
			if ($master !== 'auto' && !in_array($master, $members, true)) {
				throw new InvalidField('failovermaster', 'Failover Master Interface must be selected as member.');
			}
			$record['failovermaster'] = $master;
		}
		if ($proto === 'lacp') {
			$record['lacptimeout'] = DeviceFields::choice($values + ['lacptimeout' => 'slow'], 'lacptimeout', array_keys(self::TIMEOUTS), 'The LACP timeout is invalid.');
		}
		if ($proto === 'lacp' || $proto === 'loadbalance') {
			$record['lagghash'] = DeviceFields::choice($values + ['lagghash' => 'l2,l3,l4'], 'lagghash', array_keys(self::HASHES), 'Hash Algorithm is invalid.');
		}
		return $record;
	}

	public function titles(): array {
		return ['LAGG Interfaces', 'LAGG'];
	}

	public function schemaFields(?DOMDocument $doc = null): array {
		return ['members' => ['type' => 'list', 'required' => true, 'minItems' => 1, 'maxItems' => 32, 'unique' => true, 'label' => 'Parent Interfaces',
				'items' => ['type' => 'string', 'format' => 'printableLine', 'maxBytes' => 15]],
			'proto' => DeviceFields::options('LAGG Protocol', self::PROTOCOLS),
			'failovermaster' => DeviceFields::line('Failover Master Interface', 15),
			'lacptimeout' => DeviceFields::options('LACP Timeout', self::TIMEOUTS),
			'lagghash' => DeviceFields::options('Hash', self::HASHES), 'descr' => DeviceFields::description()];
	}

	public function choices(?array $previous, DOMDocument $doc, array $observed): array {
		$ports = DeviceFields::portChoices(self::available($previous, $doc, $observed), $doc, $observed);
		return ['members' => $ports, 'failovermaster' => [['auto', 'auto'], ...$ports], 'proto' => DeviceFields::pairs(self::PROTOCOLS),
			'lacptimeout' => DeviceFields::pairs(self::TIMEOUTS), 'lagghash' => DeviceFields::pairs(self::HASHES)];
	}

	public function values(?array $record): array {
		return ['members' => self::ports($record ?? []), 'proto' => ($record['proto'] ?? '') ?: 'none', 'failovermaster' => ($record['failovermaster'] ?? '') ?: 'auto',
			'lacptimeout' => ($record['lacptimeout'] ?? '') ?: 'slow', 'lagghash' => ($record['lagghash'] ?? '') ?: 'l2,l3,l4', 'descr' => $record['descr'] ?? ''];
	}

	public function columns(): array {
		return ['Members', 'Protocol', 'Description'];
	}

	public function cells(array $record, DOMDocument $doc): array {
		return [implode(', ', self::ports($record)), self::PROTOCOLS[$record['proto'] ?? ''] ?? '', $record['descr'] ?? ''];
	}

	public function units(array $record, DOMDocument $doc, array $observed): array {
		$name = (string)($record['laggif'] ?? '');
		$members = self::ports($record);
		$proto = (string)($record['proto'] ?? 'none');
		// The failover master is the first member.
		$master = (string)($record['failovermaster'] ?? 'auto');
		if ($proto === 'failover' && in_array($master, $members, true)) {
			$members = [$master, ...array_values(array_diff($members, [$master]))];
		}
		$commands = [DeviceUnit::ifconfig($name, 'create')];
		// A member that is absent is left out, as at pinned boot; the others still aggregate.
		foreach ($members as $member) {
			if (isset($observed[$member])) {
				array_push($commands, DeviceUnit::ifconfig($member, 'up'), DeviceUnit::ifconfig($name, 'laggport', $member));
			}
		}
		$options = ['laggproto', $proto];
		if ($proto === 'lacp') {
			$options[] = ($record['lacptimeout'] ?? 'slow') === 'fast' ? 'lacp_fast_timeout' : '-lacp_fast_timeout';
		}
		if (($proto === 'lacp' || $proto === 'loadbalance') && ($record['lagghash'] ?? '') !== '') {
			array_push($options, 'lagghash', (string)$record['lagghash']);
		}
		array_push($commands, DeviceUnit::ifconfig($name, ...$options), DeviceUnit::ifconfig($name, 'up'));
		$configured = array_keys(DeviceCatalog::configured($doc));
		$joins = [];
		foreach ($members as $member) {
			$joins[$member] = ['commands' => [DeviceUnit::ifconfig($member, 'up'), DeviceUnit::ifconfig($name, 'laggport', $member)], 'extra' => []];
		}
		return [new DeviceUnit($name, array_values(array_intersect($members, $configured)), $commands,
			identity: ['lagg', array_diff_key($record, ['descr' => true])], members: $joins)];
	}
}
