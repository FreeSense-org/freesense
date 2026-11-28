<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Nat;

use FreeSense\Firewall\Aliases\AliasGraph;
use FreeSense\Firewall\Aliases\AliasTables;
use FreeSense\Firewall\Aliases\PortRange;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/** One ordered IPv4 WAN source-translation or exemption rule. */
final readonly class OutboundMapping {
	public const array PROTOCOLS = ['any', 'tcp', 'udp', 'tcp/udp', 'icmp'];
	public const array ACTIONS = ['nat', 'no_nat'];
	private const array FIELDS = ['id', 'enabled', 'description', 'action', 'protocol', 'source', 'destination', 'static_port',
		'source_port', 'source_port_end', 'source_port_alias', 'destination_port', 'destination_port_end', 'destination_port_alias', 'interface'];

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
		if (!in_array($row['protocol'] ?? null, self::PROTOCOLS, true)) {
			throw new InvalidField('protocol', 'Choose a supported IPv4 protocol.');
		}
		$fields = ['id' => $row['id'], 'enabled' => $row['enabled'], 'action' => $row['action'], 'protocol' => $row['protocol']];
		// The uplink a mapping applies to (1.2 Interface); the WAN is the default and stays unnamed.
		if (array_key_exists('interface', $row) && $row['interface'] !== 'wan' && $row['interface'] !== '') {
			if (!is_string($row['interface']) || !\FreeSense\Network\Interfaces\InterfaceBinding::validRole($row['interface'])) {
				throw new InvalidField('interface', 'Choose an uplink interface.');
			}
			$fields['interface'] = $row['interface'];
		}
		if (array_key_exists('description', $row)) {
			$text = $row['description'];
			if (!is_string($text) || $text === '' || strlen($text) > 64 || !TextFormat::PrintableLine->accepts($text)) {
				throw new InvalidField('description', 'Use one line of up to 64 bytes.');
			}
			$fields['description'] = $text;
		}
		foreach (['source', 'destination'] as $side) {
			$value = $row[$side] ?? null;
			if (!is_string($value)) {
				throw new InvalidField($side, 'Choose any, a literal IPv4 host or network, or @AddressAlias.');
			}
			if ($value === 'any' || (str_starts_with($value, '@') && AliasGraph::validName(substr($value, 1)))) {
				$fields[$side] = $value;
			} else {
				$ip = IpLiteral::ipv4HostOrNetwork($value) ?? throw new InvalidField($side, 'Enter a valid IPv4 host, aligned prefix or @AddressAlias.');
				$fields[$side] = $ip->prefix === 0 ? 'any' : $ip->selector();
			}
			$name = $side . '_port_alias';
			$range = PortRange::fromFields($row, $side, null, false);
			if (array_key_exists($name, $row)) {
				if (!is_string($row[$name]) || !AliasGraph::validName($row[$name]) || $range !== null) {
					throw new InvalidField($name, 'Supply numeric ports or the name of one port alias.');
				}
				$fields[$name] = $row[$name];
			}
			if ($range !== null || isset($fields[$name])) {
				if (!in_array($row['protocol'], ['tcp', 'udp', 'tcp/udp'], true)) {
					throw new InvalidField('protocol', 'Port selectors require TCP, UDP or TCP/UDP.');
				}
				$fields += $range?->fields($side) ?? [];
			}
		}
		if (array_key_exists('static_port', $row)) {
			if (!is_bool($row['static_port']) || ($row['static_port'] && ($row['action'] !== 'nat' || $row['protocol'] === 'icmp'))) {
				throw new InvalidField('static_port', 'Source port preservation requires a translating transport mapping.');
			}
			if ($row['static_port']) {
				$fields['static_port'] = true;
			}
		}
		return new self($fields);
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

	public function lines(string $device, AliasTables $tables): \Generator {
		$row = $this->fields;
		$action = $row['action'] === 'no_nat' ? 'no nat' : 'nat';
		$target = $row['action'] === 'no_nat' ? '' : " -> ($device)" . (($row['static_port'] ?? false) ? ' static-port' : ' port 1024:65535');
		$from = $tables->operand($row['source']);
		$to = $tables->operand($row['destination']);
		foreach (self::protocols($row['protocol']) as $protocol) {
			$match = $protocol === 'any' ? '' : " proto $protocol";
			$sources = $this->operandPorts('source', $protocol, $tables);
			$destinations = $this->operandPorts('destination', $protocol, $tables);
			foreach ($sources as $source) {
				foreach ($destinations as $destination) {
					yield "$action on $device inet$match from $from$source to $to$destination$target\n";
				}
			}
		}
	}
}
