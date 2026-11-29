<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Nat;

use Closure;
use FreeSense\Firewall\Aliases\AliasGraph;
use FreeSense\Firewall\Aliases\AliasTables;
use FreeSense\Firewall\Aliases\PortRange;
use FreeSense\Firewall\InterfaceSelectors;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/** One ordered source translation or exemption rule on one interface. */
final readonly class OutboundMapping {
	/** The 1.2 outbound NAT protocols. */
	public const array PROTOCOLS = ['any', 'tcp', 'udp', 'tcp/udp', 'sctp', 'icmp', 'esp', 'ah', 'gre', 'ipencap', 'ipv6', 'igmp', 'carp', 'pfsync'];
	public const array PORT_PROTOCOLS = ['tcp', 'udp', 'tcp/udp', 'sctp'];
	public const array ACTIONS = ['nat', 'no_nat'];
	/** IPv4, IPv6 or both. */
	public const array FAMILIES = ['inet', 'inet6', 'inet46'];
	public const array POOL_OPTIONS = ['round-robin', 'round-robin sticky-address', 'random', 'random sticky-address', 'source-hash', 'bitmask'];
	private const array FIELDS = ['id', 'enabled', 'description', 'action', 'family', 'protocol', 'source', 'destination', 'static_port',
		'source_port', 'source_port_end', 'source_port_alias', 'destination_port', 'destination_port_end', 'destination_port_alias', 'interface',
		'source_not', 'destination_not', 'target', 'pool_options', 'source_hash_key', 'nat_port', 'nat_port_end', 'endpoint_independent', 'no_sync'];

	private function __construct(public array $fields) {}

	public static function fromFields(array $row): self {
		if (array_diff(array_keys($row), self::FIELDS)) {
			throw new InvalidField('mappings', 'An outbound mapping contains an unknown field.');
		}
		if (!is_string($row['id'] ?? null) || !TextFormat::Identifier128->accepts($row['id'])) {
			throw new InvalidField('id', 'Choose a 32-character lowercase hexadecimal mapping ID.');
		}
		if (!is_bool($row['enabled'] ?? null)) {
			throw new InvalidField('enabled', 'Select whether this mapping is enabled.');
		}
		if (!in_array($row['action'] ?? null, self::ACTIONS, true)) {
			throw new InvalidField('action', 'Choose translation or a no-NAT exemption.');
		}
		$family = $row['family'] ?? 'inet';
		if (!in_array($family, self::FAMILIES, true)) {
			throw new InvalidField('family', 'Select IPv4, IPv6 or both.');
		}
		$protocol = $row['protocol'] ?? null;
		if (!in_array($protocol, self::PROTOCOLS, true)) {
			throw new InvalidField('protocol', 'Choose a supported protocol.');
		}
		$fields = ['id' => $row['id'], 'enabled' => $row['enabled'], 'action' => $row['action'], 'protocol' => $protocol];
		if ($family !== 'inet') {
			$fields['family'] = $family;
		}
		// The interface a mapping applies to (1.2 Interface); the WAN is the default and stays unnamed.
		if (array_key_exists('interface', $row) && $row['interface'] !== 'wan' && $row['interface'] !== '') {
			if (!is_string($row['interface']) || !InterfaceBinding::validRole($row['interface'])) {
				throw new InvalidField('interface', 'Choose an assigned interface.');
			}
			$fields['interface'] = $row['interface'];
		}
		if (array_key_exists('description', $row)) {
			if (!PortForward::validDescription($row['description'])) {
				throw new InvalidField('description', 'Use one line of up to 255 bytes.');
			}
			$fields['description'] = $row['description'];
		}
		$families = $family === 'inet46' ? ['inet', 'inet6'] : [$family];
		foreach (['source', 'destination'] as $side) {
			$value = $row[$side] ?? null;
			if (!is_string($value)) {
				throw new InvalidField($side, 'Choose any, an address or network, @AddressAlias or an interface.');
			}
			if ($family === 'inet46' && IpLiteral::parse($value) !== null) {
				throw new InvalidField($side, 'A literal address needs IPv4 or IPv6 as address family.');
			}
			$fields[$side] = NatSelector::parse($value, $families[0], $side)->value;
			if ($side === 'destination' && $fields[$side] === 'self') {
				throw new InvalidField($side, 'This Firewall is a source choice only.');
			}
			$name = $side . '_port_alias';
			$range = PortRange::fromFields($row, $side, null, false);
			if (array_key_exists($name, $row)) {
				if (!is_string($row[$name]) || !AliasGraph::validName($row[$name]) || $range !== null || $protocol === 'sctp') {
					throw new InvalidField($name, 'Supply numeric ports or the name of one port alias.');
				}
				$fields[$name] = $row[$name];
			}
			if ($range !== null || isset($fields[$name])) {
				if (!in_array($protocol, self::PORT_PROTOCOLS, true)) {
					throw new InvalidField('protocol', 'Port selectors require TCP, UDP, TCP/UDP or SCTP.');
				}
				$fields += $range?->fields($side) ?? [];
			}
		}
		foreach (['source', 'destination'] as $side) {
			$name = $side . '_not';
			if (array_key_exists($name, $row)) {
				if (!is_bool($row[$name]) || ($row[$name] && $fields[$side] === 'any')) {
					throw new InvalidField($name, 'Only an address, network or alias can be inverted.');
				}
				if ($row[$name]) {
					$fields[$name] = true;
				}
			}
		}
		$nat = $row['action'] === 'nat';
		$fields += self::translation($row, $family, $nat);
		foreach (['static_port' => 'Source port preservation', 'endpoint_independent' => 'Endpoint-independent mapping'] as $flag => $title) {
			if (!array_key_exists($flag, $row)) {
				continue;
			}
			if (!is_bool($row[$flag])) {
				throw new InvalidField($flag, 'Select whether this option applies.');
			}
			if (!$row[$flag]) {
				continue;
			}
			$allowed = $flag === 'static_port' ? ['any', ...self::PORT_PROTOCOLS] : ['udp', 'tcp/udp'];
			if (!$nat || !in_array($protocol, $allowed, true)) {
				throw new InvalidField($flag, $flag === 'static_port' ? "$title requires a translating mapping for a protocol with ports."
					: "$title requires a translating UDP mapping.");
			}
			$fields[$flag] = true;
		}
		if (array_key_exists('nat_port', $row)) {
			$first = $row['nat_port'];
			$last = $row['nat_port_end'] ?? $first;
			if (!$nat || isset($fields['static_port']) || !PortRange::validPort($first) || !PortRange::validPort($last) || $last < $first
				|| !in_array($protocol, ['any', ...self::PORT_PROTOCOLS], true)) {
				throw new InvalidField('nat_port', 'Enter a translated source port or range, without Static Port.');
			}
			$fields['nat_port'] = $first;
			if ($last !== $first) {
				$fields['nat_port_end'] = $last;
			}
		} elseif (array_key_exists('nat_port_end', $row)) {
			throw new InvalidField('nat_port_end', 'Enter the first translated port too.');
		}
		if (array_key_exists('no_sync', $row)) {
			if (!is_bool($row['no_sync'])) {
				throw new InvalidField('no_sync', 'Select whether this option applies.');
			}
			if ($row['no_sync']) {
				$fields['no_sync'] = true;
			}
		}
		return new self($fields);
	}

	/**
	 * The translation address: the interface address (unset), a host, a subnet pool, a host alias pool or another interface
	 * address; and the pool options 1.2 offers for subnets and aliases.
	 * @return array<string,string>
	 */
	private static function translation(array $row, string $family, bool $nat): array {
		$target = $row['target'] ?? '';
		$pool = $row['pool_options'] ?? '';
		$key = $row['source_hash_key'] ?? '';
		$fields = [];
		$kind = 'single';
		if ($target !== '') {
			if (!$nat || !is_string($target)) {
				throw new InvalidField('target', 'Only a translating mapping has a translation address.');
			}
			if (str_starts_with($target, '@') && AliasGraph::validName(substr($target, 1))) {
				$kind = 'alias';
			} elseif (InterfaceSelectors::stored($target) && str_starts_with($target, 'address:')) {
				$kind = 'single';
			} else {
				$ip = IpLiteral::parse($target);
				if ($ip === null || $family === 'inet46' || $ip->version() !== ($family === 'inet6' ? 6 : 4) || NatSelector::linkLocal($ip)
					|| ($ip->prefix !== null && !$ip->isNetwork()) || ($ip->version() === 4 && !$ip->isIpv4Unicast())) {
					throw new InvalidField('target', 'Enter a translation address or aligned subnet of the address family, or a host @AddressAlias.');
				}
				$target = $ip->selector();
				$kind = $ip->prefix !== null && $ip->prefix < ($ip->version() === 4 ? 32 : 128) ? 'subnet' : 'single';
			}
			$fields['target'] = $target;
		}
		if ($pool !== '') {
			if (!in_array($pool, self::POOL_OPTIONS, true) || $kind === 'single') {
				throw new InvalidField('pool_options', 'Pool options apply to a translation subnet or host alias.');
			}
			if ($kind === 'alias' && !str_starts_with($pool, 'round-robin')) {
				throw new InvalidField('pool_options', 'Only Round Robin pool options may be chosen when selecting an alias.');
			}
			$fields['pool_options'] = $pool;
		}
		if ($pool === 'source-hash') {
			// Without a fixed key PF would draw a new one at every load, so the loaded rules could never be confirmed.
			if (!is_string($key) || preg_match('/\A0x[0-9a-f]{32}\z/D', $key) !== 1) {
				throw new InvalidField('source_hash_key', 'Incorrect source-hash key: "0x" must be followed by exactly 32 hexadecimal characters.');
			}
			$fields['source_hash_key'] = $key;
		} elseif ($key !== '') {
			throw new InvalidField('source_hash_key', 'A source hash key applies to the Source hash pool option.');
		}
		return $fields;
	}

	private function operandPorts(string $side, string $protocol, AliasTables $tables): array {
		$name = $this->fields[$side . '_port_alias'] ?? null;
		if ($name !== null) {
			return array_map(static fn(array $p): string => PortRange::renderBounds($p[0], $p[1]), $tables->portSets[$name][$protocol]);
		}
		$first = $this->fields[$side . '_port'] ?? null;
		return [$first === null ? '' : PortRange::renderBounds($first, $this->fields[$side . '_port_end'] ?? $first)];
	}

	public static function protocols(string $selector): array {
		return $selector === 'tcp/udp' ? ['tcp', 'udp'] : [$selector];
	}

	/** @return list<string> */
	public function families(): array {
		$family = $this->fields['family'] ?? 'inet';
		return $family === 'inet46' ? ['inet', 'inet6'] : [$family];
	}

	/**
	 * @param string $device the device of the mapping's interface
	 * @param Closure(string):string $roles the device of a role named by a selector or translation address
	 */
	public function lines(string $device, AliasTables $tables, Closure $roles): \Generator {
		$row = $this->fields;
		$action = $row['action'] === 'no_nat' ? 'no nat' : 'nat';
		foreach ($this->families() as $family) {
			$operand = static fn(string $value): string => NatSelector::parse($value, $family, 'mappings')->operand($tables, $roles);
			$from = (($row['source_not'] ?? false) ? '! ' : '') . $operand($row['source']);
			$to = (($row['destination_not'] ?? false) ? '! ' : '') . $operand($row['destination']);
			$translation = '';
			if ($row['action'] === 'nat') {
				$target = $row['target'] ?? null;
				// "(device)" is every address of the interface; IPv6 takes the first global one so link-local ones stay out.
				$target = $target === null ? ($family === 'inet' ? "($device)" : "($device:0)")
					: (InterfaceSelectors::stored($target) || str_starts_with($target, '@') ? $operand($target) : $target);
				$ports = isset($row['nat_port']) ? ' port ' . $row['nat_port'] . (isset($row['nat_port_end']) ? ':' . $row['nat_port_end'] : '')
					: (($row['static_port'] ?? false) ? '' : ' port 1024:65535');
				$pool = $row['pool_options'] ?? (str_starts_with($row['target'] ?? '', '@') ? 'round-robin' : '');
				if (isset($row['source_hash_key'])) {
					$pool .= ' ' . $row['source_hash_key'];
				}
				$translation = " -> $target$ports" . ($pool === '' ? '' : " $pool") . (($row['static_port'] ?? false) ? ' static-port' : '');
			}
			foreach (self::protocols($row['protocol']) as $protocol) {
				$name = $protocol === 'icmp' && $family === 'inet6' ? 'icmp6' : $protocol;
				$match = $protocol === 'any' ? '' : " proto $name";
				$extra = ($row['endpoint_independent'] ?? false) && $protocol === 'udp' ? ' endpoint-independent' : '';
				foreach ($this->operandPorts('source', $protocol, $tables) as $source) {
					foreach ($this->operandPorts('destination', $protocol, $tables) as $destination) {
						yield "$action on $device $family$match from $from$source to $to$destination$translation$extra\n";
					}
				}
			}
		}
	}

	/** The roles a mapping needs devices for, beside the WAN and LAN. @return list<string> */
	public function roles(): array {
		$roles = [];
		foreach ([$this->fields['interface'] ?? null, $this->fields['source'], $this->fields['destination'], $this->fields['target'] ?? null] as $index => $value) {
			if ($value === null) {
				continue;
			}
			if ($index === 0) {
				$roles[] = $value;
			} elseif (InterfaceSelectors::stored($value) && $value !== 'self') {
				$roles[] = explode(':', $value, 2)[1];
			}
		}
		return array_values(array_unique(array_diff($roles, ['wan'])));
	}

	/** The alias references of one saved mapping row, as the alias tables and port bindings read them. */
	public static function aliasRecords(array $row): array {
		$records = [$row];
		if (str_starts_with($row['target'] ?? '', '@')) {
			$records[] = ['source' => $row['target'], 'destination' => 'any', 'protocol' => $row['protocol'], 'family' => $row['family'] ?? 'inet'];
		}
		return $records;
	}
}
