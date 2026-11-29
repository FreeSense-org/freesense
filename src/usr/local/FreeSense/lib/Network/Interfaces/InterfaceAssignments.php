<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Network\Devices\DeviceCatalog;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * Interfaces > Assignments: which network port belongs to WAN, LAN and each OPTn. Reads the configuration and the observed
 * ports, validates a change completely, then edits only the `interfaces` records it names (everything else stays as saved).
 * Unknown mistakes raise InvalidField (a registered field), a changed or blocked state raises DomainException.
 */
final readonly class InterfaceAssignments {
	/** pf keywords and the words the menu and rules use for roles; none may name an interface. */
	public const array RESERVED = ['any', 'all', 'self', 'from', 'to', 'in', 'out', 'pass', 'block', 'match', 'inet', 'inet6', 'port', 'proto',
		'table', 'route', 'no', 'on', 'quick', 'log', 'user', 'group', 'queue', 'tag', 'tagged', 'limit', 'set', 'scrub', 'nat', 'rdr', 'binat'];
	public const int DESCRIPTION_MAX = 25;

	public function __construct(private InterfaceUsage $usage = new InterfaceUsage()) {}

	/**
	 * @param array<string,array<string,mixed>> $devices observed ports (InterfaceSnapshot::$devices)
	 * @return list<string> ports an interface can use, in natural order. WireGuard is offered only when its package is installed.
	 */
	public static function selectablePorts(array $devices, bool $wireguard, array $planned = []): array {
		$ports = [];
		// IPsec VTI devices of enabled tunnels can be assigned before Apply has created them (1.2 listed configured VTIs).
		foreach (array_keys($planned) as $name) {
			if (InterfaceBinding::validDevice((string)$name)) {
				$ports[(string)$name] = true;
			}
		}
		foreach ($devices as $name => $link) {
			if (InterfaceBinding::validDevice((string)$name) && $name !== 'tun_wg0' && !in_array('LOOPBACK', $link['flags'] ?? [], true)) {
				$ports[$name] = true;
			}
		}
		if ($wireguard) {
			$ports['tun_wg0'] = true;
		}
		$names = array_map('strval', array_keys($ports));
		sort($names, SORT_NATURAL);
		return $names;
	}

	/** @return array<string,string> VTI device => "IPsec VTI: <phase 1> / <phase 2>" for the enabled IPsec tunnels (Vpn\Ipsec\VtiPlan::assignable()). */
	public static function plannedVti(DOMDocument $doc): array {
		$ipsec = new \FreeSense\Vpn\Ipsec\IpsecSection($doc);
		return $ipsec->settings === [] ? [] : \FreeSense\Vpn\Ipsec\VtiPlan::assignable($ipsec, new \FreeSense\Vpn\Ipsec\NativeIpsecHost($doc, InterfaceSnapshot::fromRows([])));
	}

	/** Devices the configuration provides, assignable before they exist: VLANs and other virtual devices, and IPsec VTI. */
	public static function planned(DOMDocument $doc): array {
		return DeviceCatalog::configured($doc) + self::plannedVti($doc);
	}

	/** The assignment table: one row per interface with its port, state, addresses and what uses it. */
	public function view(DOMDocument $doc, array $devices, bool $wireguard): array {
		$allocation = InterfaceBinding::allocation($doc);
		$path = new DOMXPath($doc);
		$vti = self::planned($doc);
		$ports = array_values(array_diff(self::selectablePorts($devices, $wireguard, $vti), DeviceCatalog::members($doc)));
		$rows = [];
		foreach ($allocation['assignments'] as $assigned) {
			$role = $assigned['role'];
			$device = $assigned['device'];
			$link = $device === null ? [] : ($devices[$device] ?? []);
			$descr = trim($path->evaluate('string(/freesense/interfaces/' . $role . '/descr)'));
			$usage = $this->usage->of($doc, $role);
			$rows[] = ['role' => $role, 'label' => $descr !== '' ? $descr : strtoupper($role), 'description' => $descr, 'device' => $device,
				'present' => $device !== null && isset($devices[$device]), 'enabled' => $assigned['enabled'],
				'mac' => $link['mac'] ?? '', 'link' => self::linkState($link),
				'ipv4' => self::addressLabel($path, $role, 'ipaddr', 'subnet'), 'ipv6' => self::addressLabel($path, $role, 'ipaddrv6', 'subnetv6'),
				'usage' => $usage, 'deletable' => !in_array($role, ['wan', 'lan'], true) && $usage === []];
		}
		$claimed = $allocation['claimed'];
		$choices = [];
		foreach ($ports as $name) {
			$link = $devices[$name] ?? [];
			$choices[] = ['name' => $name, 'mac' => $link['mac'] ?? '', 'link' => self::linkState($link), 'media' => $link['media'] ?? '']
				+ (isset($vti[$name]) ? ['label' => $vti[$name]] : []);
		}
		$available = array_values(array_filter($choices, static fn(array $port): bool => !in_array($port['name'], $claimed, true)));
		$identity = ['rows' => array_map(static fn(array $row): array => [$row['role'], $row['device'], $row['enabled'], $row['description']], $rows),
			'ports' => $ports];
		return ['revision' => hash('sha256', json_encode($identity, JSON_THROW_ON_ERROR)), 'assignments' => $rows, 'nextRole' => $allocation['nextRole'],
			'ports' => $choices, 'availableDevices' => array_column($available, 'name')];
	}

	/** One port per interface. Several interfaces may swap ports in one save. */
	public function assignPorts(DOMDocument $doc, array $desired, array $devices, bool $wireguard): array {
		$allocation = InterfaceBinding::allocation($doc);
		$current = [];
		foreach ($allocation['assignments'] as $row) {
			$current[$row['role']] = $row['device'];
		}
		$selectable = array_diff(self::selectablePorts($devices, $wireguard, self::planned($doc)), DeviceCatalog::members($doc));
		$seen = [];
		foreach ($desired as $role => $device) {
			if (!array_key_exists($role, $current)) {
				throw new InvalidField('ports', 'Choose ports for existing interfaces only.');
			}
			if (isset($seen[$device])) {
				throw new InvalidField('ports', "The port $device is selected for more than one interface.");
			}
			$seen[$device] = true;
			if ($device !== $current[$role] && !in_array($device, $selectable, true)) {
				throw new InvalidField('ports', "The port $device is not available on this system.");
			}
		}
		foreach ($allocation['claimed'] as $owner) {
			$keeper = array_search($owner, $current, true);
			if (isset($seen[$owner]) && ($keeper === false || !array_key_exists($keeper, $desired))) {
				throw new InvalidField('ports', "The port $owner belongs to another interface.");
			}
		}
		$changed = [];
		$path = new DOMXPath($doc);
		foreach ($desired as $role => $device) {
			if ($device === $current[$role]) {
				continue;
			}
			$element = $path->query('/freesense/interfaces/' . $role)->item(0);
			if (!$element instanceof DOMElement) {
				throw new InvalidField('ports', 'Choose ports for existing interfaces only.');
			}
			// Selecting the physical port replaces a prior logical device override.
			foreach ($path->query('./device', $element) as $override) {
				$element->removeChild($override);
			}
			self::put($element, 'if', $device);
			$changed[$role] = $device;
		}
		return $changed;
	}

	/** Add the next OPTn on a free port. */
	public function add(DOMDocument $doc, string $device, array $devices, bool $wireguard): array {
		$view = $this->view($doc, $devices, $wireguard);
		if (!in_array($device, $view['availableDevices'], true)) {
			throw new InvalidField('device', 'Choose an available network port.');
		}
		try {
			InterfaceBinding::assignOpt($doc, $view['nextRole'], $device);
		} catch (InvalidArgumentException) {
			throw new InvalidField('device', 'This port or role is already assigned.');
		}
		return ['role' => $view['nextRole'], 'device' => $device];
	}

	/** Remove an OPTn that nothing refers to. WAN and LAN stay; so does anything in use (the refusal names where). */
	public function delete(DOMDocument $doc, string $role): array {
		if (!InterfaceBinding::validRole($role)) {
			throw new InvalidField('role', 'Choose an assigned interface.');
		}
		$element = (new DOMXPath($doc))->query('/freesense/interfaces/' . $role)->item(0);
		if (!$element instanceof DOMElement) {
			throw new InvalidField('role', 'Choose an assigned interface.');
		}
		if ($role === 'wan' || $role === 'lan') {
			throw new InvalidField('role', 'The ' . strtoupper($role) . ' interface cannot be deleted.');
		}
		$use = $this->usage->of($doc, $role);
		if ($use !== []) {
			throw new InvalidField('role', 'The interface is in use: ' . self::describeUsage($use) . '. Remove those first.');
		}
		$element->parentNode->removeChild($element);
		return ['role' => $role];
	}

	/** @return list<array{area:string,count:int}> */
	public function usageOf(DOMDocument $doc, string $role): array {
		return $this->usage->of($doc, $role);
	}

	/** A request to disable an interface that something uses is refused: policy for a disabled role cannot activate. */
	public function requireUnused(DOMDocument $doc, string $role, string $field): void {
		$use = $this->usage->of($doc, $role);
		if ($use !== []) {
			throw new InvalidField($field, 'The interface is in use: ' . self::describeUsage($use) . '. Remove those first.');
		}
	}

	/** @param list<array{area:string,count:int}> $use */
	public static function describeUsage(array $use): string {
		return implode(', ', array_map(static fn(array $row): string => $row['area'] . ($row['count'] > 1 ? ' (' . $row['count'] . ')' : ''), $use));
	}

	/** An interface name unique among interfaces, aliases and groups; no keyword, not only digits. */
	public function checkDescription(DOMDocument $doc, string $role, string $description): void {
		$label = 'Description';
		if ($description === '' || strlen($description) > self::DESCRIPTION_MAX
			|| preg_match('/\A[A-Za-z0-9_-](?:[A-Za-z0-9 _-]{0,' . (self::DESCRIPTION_MAX - 2) . '}[A-Za-z0-9_-])?\z/', $description) !== 1) {
			throw new InvalidField('descr', "$label must be 1 to " . self::DESCRIPTION_MAX . ' letters, digits, spaces, "-" or "_".');
		}
		if (ctype_digit($description)) {
			throw new InvalidField('descr', "$label cannot contain only numbers.");
		}
		$lower = strtolower($description);
		if (in_array($lower, self::RESERVED, true)) {
			throw new InvalidField('descr', 'This word is reserved and cannot name an interface.');
		}
		$path = new DOMXPath($doc);
		foreach ($path->query('/freesense/interfaces/*') as $other) {
			if (!$other instanceof DOMElement || $other->tagName === $role) {
				continue;
			}
			$name = trim($path->evaluate('string(descr)', $other));
			if (strtolower($name !== '' ? $name : $other->tagName) === $lower || $other->tagName === $lower) {
				throw new InvalidField('descr', 'An interface with this description already exists.');
			}
		}
		foreach ($path->query('/freesense/aliases//*[self::name]|/freesense/aliases//@name|/freesense/interface_groups/group/name') as $taken) {
			if (strtolower(trim($taken->textContent)) === $lower) {
				throw new InvalidField('descr', 'An alias or an interface group already uses this name.');
			}
		}
	}

	public static function linkState(array $link): string {
		if ($link === []) {
			return 'missing';
		}
		$flags = $link['flags'] ?? [];
		if (!in_array('UP', $flags, true)) {
			return 'admin_down';
		}
		$status = strtolower($link['status'] ?? '');
		$up = $status === '' ? in_array('RUNNING', $flags, true) : in_array($status, ['active', 'associated', 'running'], true);
		return $up ? 'up' : 'down';
	}

	/** DHCP, a type word or `address/prefix` as the old table showed it. Empty for no address. */
	public static function addressLabel(DOMXPath $path, string $role, string $address, string $prefix): string {
		$value = trim($path->evaluate("string(/freesense/interfaces/$role/$address)"));
		if ($value === '' || $value === 'none') {
			return '';
		}
		$length = trim($path->evaluate("string(/freesense/interfaces/$role/$prefix)"));
		if (preg_match('/\A[a-z0-9]+\z/', $value) === 1 && !ctype_digit($value) && !str_contains($value, '.') && !str_contains($value, ':')) {
			return ['dhcp' => 'DHCP', 'pppoe' => 'PPPoE', 'pptp' => 'PPTP', 'l2tp' => 'L2TP', 'ppp' => 'PPP', 'dhcp6' => 'DHCPv6', 'slaac' => 'SLAAC',
				'track6' => 'Track interface', '6rd' => '6rd', '6to4' => '6to4'][$value] ?? $value;
		}
		return $value . ($length === '' ? '' : '/' . $length);
	}

	/** Set or add one scalar child in its place. */
	public static function put(DOMElement $parent, string $name, ?string $value): void {
		$found = null;
		foreach ($parent->childNodes as $node) {
			if ($node instanceof DOMElement && $node->tagName === $name) {
				if ($found !== null) {
					throw new DomainException('Ambiguous interface configuration.');
				}
				$found = $node;
			}
		}
		if ($value === null) {
			$found?->parentNode->removeChild($found);
			return;
		}
		$found ??= $parent->appendChild($parent->ownerDocument->createElement($name));
		$found->textContent = $value;
	}
}
