<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Devices;

use DOMDocument;
use DOMXPath;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * Interfaces > Bridges: `bridges/bridged` entries. Members and the port lists name assigned interfaces (wan, lan, optN);
 * `ifpriority` and `ifpathcost` are `role:value` comma lists.
 */
final readonly class BridgeKind implements DeviceKind {
	/** Port list element => its pinned label. */
	private const array PORT_LISTS = ['span' => 'Span Port', 'edge' => 'Edge Ports', 'autoedge' => 'Auto Edge Ports', 'ptp' => 'PTP Ports',
		'autoptp' => 'Auto PTP Ports', 'static' => 'Sticky Ports', 'private' => 'Private Ports', 'stp' => 'STP Interfaces'];
	/** Numeric element => label, minimum, maximum. */
	private const array NUMBERS = ['maxaddr' => ['Cache Size', 0, 1000000], 'timeout' => ['Cache expire time', 0, 1000000],
		'maxage' => ['Valid time', 6, 40], 'fwdelay' => ['Forward time', 4, 30], 'hellotime' => ['Hello time', 1, 2],
		'priority' => ['Priority', 0, 61440], 'holdcnt' => ['Hold Count', 1, 10]];
	private const array PROTOCOLS = ['rstp' => 'RSTP', 'stp' => 'STP'];

	public function key(): string {
		return 'bridge';
	}

	public function path(): array {
		return ['bridges', 'bridged'];
	}

	/** @return list<string> */
	private static function listed(array $record, string $field): array {
		return array_values(array_filter(array_map('trim', explode(',', (string)($record[$field] ?? '')))));
	}

	public function names(array $record): array {
		return [(string)($record['bridgeif'] ?? '')];
	}

	/** @return array<string,string> role => device of the enabled assignments among the given roles */
	private static function devices(array $roles, DOMDocument $doc): array {
		$devices = [];
		foreach ($roles as $role) {
			try {
				$devices[$role] = InterfaceBinding::forRole($doc, $role)->device;
			} catch (InvalidArgumentException) {
				// A disabled or unassigned member is left out of the bridge.
			}
		}
		return $devices;
	}

	public function parents(array $record, DOMDocument $doc): array {
		return array_values(self::devices(self::listed($record, 'members'), $doc));
	}

	public function label(string $name, array $record): string {
		$descr = (string)($record['descr'] ?? '');
		return strtoupper($name) . ' (' . implode(', ', self::listed($record, 'members')) . ')' . ($descr === '' ? '' : " - $descr");
	}

	/** Assigned interfaces a bridge can hold: no bridge and no GRE. @return array<string,string> role => label */
	public static function candidates(DOMDocument $doc): array {
		$path = new DOMXPath($doc);
		$roles = [];
		foreach (InterfaceBinding::allocation($doc)['assignments'] as $row) {
			if ($row['device'] !== null && $row['enabled'] && preg_match('/\A(?:bridge|gre)[0-9]/', $row['device']) !== 1) {
				$descr = trim($path->evaluate("string(/freesense/interfaces/{$row['role']}/descr)"));
				$roles[$row['role']] = $descr !== '' ? $descr : strtoupper($row['role']);
			}
		}
		return $roles;
	}

	public function record(array $values, ?array $previous, array $others, DOMDocument $doc, array $observed): array {
		$candidates = self::candidates($doc);
		$list = static function (string $field) use ($values): array {
			return array_values(array_unique(array_filter(array_map('strval', (array)($values[$field] ?? [])))));
		};
		$members = $list('members');
		if ($members === []) {
			throw new InvalidField('members', 'At least one member interface must be selected for a bridge.');
		}
		foreach ($members as $member) {
			if (!isset($candidates[$member])) {
				throw new InvalidField('members', "The interface $member does not exist or cannot be a member of a bridge.");
			}
			foreach ($others as $other) {
				if (in_array($member, self::listed($other, 'members'), true)) {
					throw new InvalidField('members', "$candidates[$member] is part of another bridge. Remove the interface from bridge members to continue.");
				}
			}
		}
		$stp = ($values['enablestp'] ?? false) === true;
		$record = ['members' => implode(',', $members)];
		if ($stp) {
			$record['enablestp'] = '';
		}
		$record['descr'] = DeviceFields::text($values, 'descr');
		foreach (self::NUMBERS as $field => [$label, $min, $max]) {
			$record[$field] = DeviceFields::integer($values, $field, $min, $max, "$label needs to be an integer between $min and $max.", true);
		}
		$record['proto'] = DeviceFields::choice($values + ['proto' => 'rstp'], 'proto', array_keys(self::PROTOCOLS), 'The spanning tree protocol is invalid.');
		if (($values['ip6linklocal'] ?? false) === true) {
			$record['ip6linklocal'] = '';
		}
		$costs = ['ifpriority' => [], 'ifpathcost' => []];
		foreach ((array)($values['ports'] ?? []) as $row) {
			$role = trim((string)($row['role'] ?? ''));
			if (!in_array($role, $members, true)) {
				if ($role === '' && trim((string)($row['priority'] ?? '') . ($row['pathcost'] ?? '')) === '') {
					continue;
				}
				throw new InvalidField('ports', 'STP port settings belong to bridge members only.');
			}
			if (($priority = trim((string)($row['priority'] ?? ''))) !== '') {
				if (preg_match('/\A[0-9]{1,3}\z/', $priority) !== 1 || (int)$priority > 240) {
					throw new InvalidField('ports', "$candidates[$role]: the STP priority needs to be an integer between 0 and 240.");
				}
				$costs['ifpriority'][] = "$role:$priority";
			}
			if (($cost = trim((string)($row['pathcost'] ?? ''))) !== '') {
				if (preg_match('/\A[1-9][0-9]{0,8}\z/', $cost) !== 1 || (int)$cost > 200000000) {
					throw new InvalidField('ports', "$candidates[$role]: the STP path cost needs to be an integer between 1 and 200000000.");
				}
				$costs['ifpathcost'][] = "$role:$cost";
			}
		}
		$record['ifpriority'] = implode(',', $costs['ifpriority']);
		$record['ifpathcost'] = implode(',', $costs['ifpathcost']);
		foreach (self::PORT_LISTS as $field => $label) {
			$ports = $list($field);
			foreach ($ports as $port) {
				if ($field === 'span') {
					if (in_array($port, $members, true) || !isset($candidates[$port])) {
						throw new InvalidField($field, 'A span interface cannot be part of the bridge.');
					}
				} elseif (!in_array($port, $members, true)) {
					throw new InvalidField($field, "$label: $port is not part of the bridge.");
				}
				if ($field === 'stp') {
					$device = self::devices([$port], $doc)[$port] ?? '';
					if (str_contains($device, '.') || preg_match('/\A(?:gif|gre|vxlan|ovpn|ipsec|tun|tap|pppoe|ppp|wg|tun_wg)/', $device) === 1) {
						throw new InvalidField($field, "STP interface ($candidates[$port]) must not be a pseudo-interface or a VLAN interface.");
					}
				}
			}
			if ($ports !== []) {
				$record[$field] = implode(',', $ports);
			}
		}
		$name = (string)($previous['bridgeif'] ?? '');
		if ($name === '') {
			$name = DeviceFields::nextName('bridge', [...array_map(static fn(array $other): string => (string)($other['bridgeif'] ?? ''), $others),
				...array_keys($observed)]);
		}
		return $record + ['bridgeif' => $name];
	}

	public function titles(): array {
		return ['Bridge Interfaces', 'bridge'];
	}

	public function schemaFields(?DOMDocument $doc = null): array {
		$ports = static fn(string $label, int $min = 0): array => ['type' => 'list', 'required' => true, 'minItems' => $min, 'maxItems' => 128,
			'unique' => true, 'label' => $label, 'items' => ['type' => 'string', 'format' => 'assignedRole', 'maxBytes' => 32]];
		$number = static fn(string $name): array => DeviceFields::line(self::NUMBERS[$name][0], 9);
		$fields = ['members' => $ports('Member Interfaces', 1), 'descr' => DeviceFields::description(), 'maxaddr' => $number('maxaddr'),
			'timeout' => $number('timeout')];
		foreach (self::PORT_LISTS as $name => $label) {
			if ($name !== 'stp') {
				$fields[$name] = $ports($label);
			}
		}
		$member = static fn(string $label, int $max): array => ['type' => 'string', 'required' => false, 'maxBytes' => $max, 'format' => 'printableLine', 'label' => $label];
		return $fields + ['ip6linklocal' => DeviceFields::flag('Enable IPv6 auto linklocal'), 'enablestp' => DeviceFields::flag('Enable RSTP/STP'),
			'proto' => DeviceFields::options('Protocol', self::PROTOCOLS), 'stp' => $ports(self::PORT_LISTS['stp']),
			'maxage' => $number('maxage'), 'fwdelay' => $number('fwdelay'), 'hellotime' => $number('hellotime'), 'priority' => $number('priority'),
			'holdcnt' => $number('holdcnt'),
			'ports' => ['type' => 'list', 'required' => true, 'minItems' => 0, 'maxItems' => 128, 'label' => 'STP port settings',
				'items' => ['type' => 'record', 'fields' => ['role' => $member('Interface (lan, opt1)', 32), 'priority' => $member('Priority (0-240)', 3),
					'pathcost' => $member('Path cost', 9)]]]];
	}

	public function choices(?array $previous, DOMDocument $doc, array $observed): array {
		$roles = DeviceFields::pairs(self::candidates($doc));
		return ['members' => $roles, 'proto' => DeviceFields::pairs(self::PROTOCOLS)] + array_fill_keys(array_keys(self::PORT_LISTS), $roles);
	}

	public function values(?array $record): array {
		$record ??= [];
		$values = ['members' => self::listed($record, 'members'), 'descr' => $record['descr'] ?? '', 'ip6linklocal' => isset($record['ip6linklocal']),
			'enablestp' => isset($record['enablestp']), 'proto' => ($record['proto'] ?? '') ?: 'rstp'];
		foreach (array_keys(self::NUMBERS) as $field) {
			$values[$field] = $record[$field] ?? '';
		}
		foreach (array_keys(self::PORT_LISTS) as $field) {
			$values[$field] = self::listed($record, $field);
		}
		$ports = [];
		foreach (['ifpriority' => 'priority', 'ifpathcost' => 'pathcost'] as $field => $column) {
			foreach (self::listed($record, $field) as $item) {
				[$role, $value] = array_pad(explode(':', $item, 2), 2, '');
				$ports[$role] = [...($ports[$role] ?? ['role' => $role]), $column => $value];
			}
		}
		return $values + ['ports' => array_values($ports)];
	}

	public function columns(): array {
		return ['Members', 'Description'];
	}

	public function cells(array $record, DOMDocument $doc): array {
		$names = self::candidates($doc);
		return [implode(', ', array_map(static fn(string $role): string => $names[$role] ?? strtoupper($role), self::listed($record, 'members'))),
			$record['descr'] ?? ''];
	}

	public function units(array $record, DOMDocument $doc, array $observed): array {
		$name = (string)($record['bridgeif'] ?? '');
		$members = self::devices(self::listed($record, 'members'), $doc);
		$present = array_filter($members, static fn(string $device): bool => isset($observed[$device]));
		$bridge = static fn(string ...$arguments): array => DeviceUnit::ifconfig($name, ...$arguments);
		$commands = [$bridge('create')];
		// Every member gets the smallest MTU among them, which the bridge then takes.
		$mtus = array_filter(array_map(static fn(string $device): int => (int)($observed[$device]['mtu'] ?? 0), $present));
		foreach ($present as $device) {
			if ($mtus !== [] && (int)($observed[$device]['mtu'] ?? 0) > min($mtus)) {
				$commands[] = DeviceUnit::ifconfig($device, 'mtu', (string)min($mtus));
			}
			array_push($commands, DeviceUnit::ifconfig($device, 'up'), $bridge('addm', $device));
		}
		$extra = [];
		$each = static function (string $field, string $command) use ($record, $present, $bridge, &$extra): void {
			foreach (self::listed($record, $field) as $role) {
				if (isset($present[$role])) {
					$extra[] = $bridge($command, $present[$role]);
				}
			}
		};
		if (isset($record['enablestp'])) {
			$extra[] = $bridge('proto', ($record['proto'] ?? '') ?: 'rstp');
			$each('stp', 'stp');
			foreach (['maxage' => 'maxage', 'fwdelay' => 'fwddelay', 'hellotime' => 'hellotime', 'priority' => 'priority', 'holdcnt' => 'holdcnt'] as $field => $option) {
				if (($record[$field] ?? '') !== '') {
					$extra[] = $bridge($option, (string)$record[$field]);
				}
			}
			foreach (['ifpriority', 'ifpathcost'] as $field) {
				foreach (self::listed($record, $field) as $item) {
					[$role, $value] = array_pad(explode(':', $item, 2), 2, '');
					if (isset($present[$role]) && $value !== '') {
						$extra[] = $bridge($field, $present[$role], $value);
					}
				}
			}
		}
		foreach (['maxaddr', 'timeout'] as $field) {
			if (($record[$field] ?? '') !== '') {
				$extra[] = $bridge($field, (string)$record[$field]);
			}
		}
		foreach (self::listed($record, 'span') as $role) {
			if (($device = self::devices([$role], $doc)[$role] ?? null) !== null && isset($observed[$device])) {
				$extra[] = $bridge('span', $device);
			}
		}
		foreach (['edge' => 'edge', 'autoedge' => '-autoedge', 'ptp' => 'ptp', 'autoptp' => '-autoptp', 'static' => 'sticky', 'private' => 'private'] as $field => $option) {
			$each($field, $option);
		}
		// With auto link-local the flag moves from every member to the bridge.
		$auto = isset($record['ip6linklocal']);
		$extra[] = ['/usr/sbin/ndp', '-i', $name, '--', ($auto ? '' : '-') . 'auto_linklocal'];
		foreach ($present as $device) {
			$extra[] = ['/usr/sbin/ndp', '-i', $device, '--', ($auto ? '-' : '') . 'auto_linklocal'];
		}
		$commands[] = $bridge('up');
		$configured = array_keys(DeviceCatalog::configured($doc));
		// A member that joins a running bridge: the smaller of the two MTUs wins, set on the bridge so every member follows.
		$joins = [];
		$own = (int)($observed[$name]['mtu'] ?? 0);
		foreach ($members as $role => $device) {
			$steps = [];
			$mtu = (int)($observed[$device]['mtu'] ?? 0);
			if ($own > 0 && $mtu > 0 && $mtu !== $own) {
				$steps[] = $mtu > $own ? DeviceUnit::ifconfig($device, 'mtu', (string)$own) : $bridge('mtu', (string)$mtu);
			}
			array_push($steps, DeviceUnit::ifconfig($device, 'up'), $bridge('addm', $device));
			$options = array_values(array_filter($extra, static fn(array $argv): bool => in_array($device, $argv, true)));
			$joins[$device] = ['commands' => $steps, 'extra' => $options];
		}
		// Every member and option, whether present or not: what is observed now never rebuilds the bridge.
		$identity = ['bridge', array_diff_key($record, ['descr' => true]), $members];
		return [new DeviceUnit($name, array_values(array_intersect($members, $configured)), $commands, $extra, identity: $identity, members: $joins)];
	}
}
