<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Nat;

use FreeSense\Firewall\InterfaceSelectors;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/**
 * One bidirectional (BINAT) mapping or its exception. The internal prefix supplies the size of the external one. IPv4 and IPv6
 * mappings on any assigned interface; the internal side may also be any address or an interface's address or network.
 */
final readonly class OneToOneMapping {
	private const array FIELDS = ['id', 'enabled', 'family', 'interface', 'no_binat', 'external', 'internal', 'internal_not',
		'destination', 'destination_not', 'description', 'reflection'];
	public const array REFLECTION = ['enable', 'disable'];

	private function __construct(public array $fields, public string $family, public ?IpLiteral $internal, public ?IpLiteral $external) {}

	/** The external block of an internal host or prefix, starting at the given address. */
	public static function external(string $address, IpLiteral $inside): ?IpLiteral {
		$ip = IpLiteral::parse($address);
		if ($ip === null || $ip->prefix !== null || $ip->version() !== $inside->version()) {
			return null;
		}
		$block = IpLiteral::parse($address . '/' . ($inside->prefix ?? ($inside->version() === 4 ? 32 : 128)));
		return $block !== null && $block->isNetwork() && self::unicast($block) ? $block : null;
	}

	private static function unicast(IpLiteral $ip): bool {
		return $ip->version() === 4 ? $ip->isIpv4Unicast() && IpLiteral::ipv4UnicastSelector($ip->selector()) !== null
			: $ip->isRoutedIpv6();
	}

	public static function fromFields(array $fields): self {
		if (array_diff(array_keys($fields), self::FIELDS)) {
			throw new InvalidField('mappings', 'A 1:1 mapping contains an unknown setting.');
		}
		$id = $fields['id'] ?? null;
		if (!is_string($id) || !TextFormat::Identifier128->accepts($id)) throw new InvalidField('id', 'Choose a valid mapping ID.');
		if (!is_bool($fields['enabled'] ?? null)) throw new InvalidField('enabled', 'Choose whether the mapping is enabled.');
		$family = $fields['family'] ?? NatSelector::INET;
		if (!in_array($family, PortForward::FAMILIES, true)) throw new InvalidField('family', 'Select IPv4 or IPv6.');
		foreach (['no_binat', 'internal_not', 'destination_not'] as $flag) {
			if (array_key_exists($flag, $fields) && !is_bool($fields[$flag])) throw new InvalidField($flag, 'Select whether this option applies.');
		}
		$result = ['id' => $id, 'enabled' => $fields['enabled']];
		if ($family !== NatSelector::INET) $result['family'] = $family;
		$interface = $fields['interface'] ?? 'wan';
		if (!is_string($interface) || ($interface !== '' && !InterfaceBinding::validRole($interface))) {
			throw new InvalidField('interface', 'Select an assigned interface.');
		}
		if ($interface !== '' && $interface !== 'wan') $result['interface'] = $interface;
		$noBinat = $fields['no_binat'] ?? false;
		if ($noBinat) $result['no_binat'] = true;

		$value = $fields['internal'] ?? null;
		$internal = null;
		if ($value === 'any' || (is_string($value) && InterfaceSelectors::stored($value) && $value !== 'self')) {
			$result['internal'] = $value;
		} else {
			$ip = is_string($value) ? NatSelector::literal($value, $family) : null;
			if ($ip === null || !self::unicast($ip)) {
				throw new InvalidField('internal', $family === NatSelector::INET6 ? 'Enter a global or unique local IPv6 host or aligned prefix, any or an interface.'
					: 'Enter a unicast IPv4 host or an aligned subnet, any or an interface.');
			}
			$internal = $ip;
			$result['internal'] = $ip->selector();
		}
		if ($fields['internal_not'] ?? false) {
			if ($result['internal'] === 'any') throw new InvalidField('internal_not', 'Any address cannot be inverted.');
			$result['internal_not'] = true;
		}

		$value = $fields['external'] ?? null;
		$external = null;
		if (!($noBinat && ($value === null || $value === ''))) {
			if (is_string($value) && InterfaceSelectors::stored($value) && str_starts_with($value, 'address:')) {
				if ($internal !== null && $internal->prefix !== null && $internal->prefix < ($internal->version() === 4 ? 32 : 128)) {
					throw new InvalidField('external', 'An interface address maps one internal host, not a subnet.');
				}
				$result['external'] = $value;
			} else {
				$probe = $internal ?? IpLiteral::parse($family === NatSelector::INET6 ? '2001:db8::1' : '192.0.2.1');
				$external = is_string($value) ? self::external($value, $probe) : null;
				if ($external === null) throw new InvalidField('external', 'Enter the first unicast address of an equally sized external subnet.');
				if ($internal !== null && $internal->overlaps($external)) throw new InvalidField('external', 'The external and internal ranges must be distinct.');
				$result['external'] = inet_ntop(inet_pton($value));
			}
		}

		$destination = NatSelector::parse($fields['destination'] ?? null, $family, 'destination')->value;
		if ($destination === 'self') throw new InvalidField('destination', 'This Firewall cannot be a 1:1 destination.');
		$result['destination'] = $destination;
		if ($fields['destination_not'] ?? false) {
			if ($destination === 'any') throw new InvalidField('destination_not', 'Any destination cannot be inverted.');
			$result['destination_not'] = true;
		}
		if (array_key_exists('description', $fields)) {
			if (!PortForward::validDescription($fields['description'])) throw new InvalidField('description', 'Use one line of up to 255 bytes.');
			$result['description'] = $fields['description'];
		}
		if (array_key_exists('reflection', $fields)) {
			if (!in_array($fields['reflection'], self::REFLECTION, true)) {
				throw new InvalidField('reflection', 'Use the system default or switch NAT reflection on or off.');
			}
			$result['reflection'] = $fields['reflection'];
		}
		return new self($result, $family, $internal, $external);
	}

	public function exception(): bool {
		return $this->fields['no_binat'] ?? false;
	}

	/** The external side as PF writes it, sized like the internal subnet. */
	public function target(\Closure $device): string {
		if ($this->external === null) {
			return NatSelector::parse($this->fields['external'], $this->family, 'external')->operand(null, $device);
		}
		return $this->external->selector();
	}

	/** The roles named beside the LAN and WAN. @return list<string> */
	public function roles(): array {
		$roles = [$this->fields['interface'] ?? 'wan'];
		foreach ([$this->fields['external'] ?? '', $this->fields['internal'], $this->fields['destination']] as $value) {
			if ($value !== 'self' && InterfaceSelectors::stored($value)) {
				$roles[] = explode(':', $value, 2)[1];
			}
		}
		return array_values(array_unique(array_diff($roles, ['wan', 'lan'])));
	}

	/** A translation must not take over the firewall's own addresses. @param array<string,string> $cidrs lan_cidr and wan_cidr when static */
	public function requireLinks(array $cidrs): void {
		if ($this->exception() || $this->family !== NatSelector::INET) {
			return;
		}
		$own = [];
		foreach (['lan', 'wan'] as $role) {
			if (isset($cidrs[$role . '_cidr'])) {
				$own[$role] = IpLiteral::parse(explode('/', $cidrs[$role . '_cidr'])[0]);
			}
		}
		foreach ($own as $address) {
			if ($this->internal?->overlaps($address)) {
				throw new InvalidField('internal', 'Use an internal host or range that excludes the firewall.');
			}
		}
		foreach (['internal' => $this->internal, 'external' => ($this->fields['interface'] ?? 'wan') === 'wan' ? $this->external : null] as $side => $block) {
			$role = $side === 'internal' ? 'lan' : 'wan';
			if ($block === null || !isset($cidrs[$role . '_cidr']) || ($block->prefix ?? 32) !== 32) {
				continue;
			}
			$network = LanAddress::network($cidrs[$role . '_cidr']);
			if ($block->overlaps(IpLiteral::parse($network)) && !LanAddress::isHostOnNetwork($block->selector(), $network)) {
				throw new InvalidField($side, 'Use a usable host address of the interface network.');
			}
		}
		if ($this->external === null) {
			return;
		}
		$single = ($this->external->prefix ?? 32) === 32;
		if (isset($own['lan']) && $this->external->overlaps($own['lan'])) {
			throw new InvalidField('external', 'The external address is the firewall itself.');
		}
		if (isset($own['wan']) && !$single && $this->external->overlaps($own['wan'])) {
			throw new InvalidField('external', 'Choose a routed external block that excludes the firewall.');
		}
	}
}
