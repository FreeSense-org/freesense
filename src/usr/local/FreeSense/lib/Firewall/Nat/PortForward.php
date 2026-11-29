<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Nat;

use FreeSense\Firewall\Aliases\AliasGraph;
use FreeSense\Firewall\Aliases\PortRange;
use FreeSense\Firewall\InterfaceSelectors;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/**
 * One redirect of one address family. Without `filter` the forward permits exactly the traffic it translates (1.2 association
 * "pass"): the WAN address or an alias address to a LAN host. With `filter` = `rules` it only translates and the firewall rules
 * decide (1.2 associations "none" and "rule"); then any interface, destination, exception and target apply.
 */
final readonly class PortForward {
	/** The 1.2 port forward protocols; only the first four carry ports. */
	public const array PROTOCOLS = ['tcp', 'udp', 'tcp/udp', 'sctp', 'any', 'icmp', 'esp', 'ah', 'gre', 'ipencap', 'ipv6', 'igmp', 'pim', 'ospf'];
	public const array PORT_PROTOCOLS = ['tcp', 'udp', 'tcp/udp', 'sctp'];
	public const array FAMILIES = [NatSelector::INET, NatSelector::INET6];
	private const array PORT_FIELDS = ['public_port', 'public_port_end', 'public_port_alias', 'target_port', 'target_port_alias',
		'source_port', 'source_port_end', 'source_port_alias'];
	private const array FIELDS = ['id', 'enabled', 'family', 'protocol', 'description', 'public_port', 'public_port_end', 'target',
		'target_port', 'target_port_alias', 'source', 'source_port', 'source_port_end', 'source_port_alias', 'public_port_alias', 'public_vip',
		'filter', 'interface', 'destination', 'destination_not', 'source_not', 'no_redirect', 'reflection', 'no_sync', 'rule'];
	public const string RULES = 'rules';
	/** Pure NAT, NAT + Proxy or off; unset follows the system default. */
	public const array REFLECTION = ['purenat', 'proxy', 'disable'];
	/** The local resolver or time server is a usual redirect target. */
	private const array LOOPBACK = [NatSelector::INET => '127.0.0.1', NatSelector::INET6 => '::1'];

	private function __construct(
		public string $id, public bool $enabled, public string $family, public string $protocol, public ?string $description,
		public ?int $publicFirst, public ?int $publicLast, public ?string $target, public ?int $targetFirst, public ?string $targetPortAlias,
		private ?string $source, private ?PortRange $sourcePorts, public ?string $sourceAlias,
		public ?string $sourcePortAlias, public ?string $publicPortAlias, public ?string $publicVip,
		public ?string $filter, public ?string $interface, public ?string $destination, public bool $destinationNot,
		public bool $sourceNot, public bool $noRedirect, public ?string $reflection, public bool $noSync, public ?string $rule,
	) {}

	public static function fromFields(array $fields): self {
		if (array_diff(array_keys($fields), self::FIELDS) !== []) {
			throw new InvalidField('forwards', 'A port forward contains an unknown field.');
		}
		$id = $fields['id'] ?? null;
		if (!is_string($id) || !TextFormat::Identifier128->accepts($id)) {
			throw new InvalidField('id', 'Use a 32-character lowercase hexadecimal forward identifier.');
		}
		if (!is_bool($fields['enabled'] ?? null)) {
			throw new InvalidField('enabled', 'Select whether the port forward is enabled.');
		}
		$family = $fields['family'] ?? NatSelector::INET;
		if (!in_array($family, self::FAMILIES, true)) {
			throw new InvalidField('family', 'Select IPv4 or IPv6.');
		}
		$protocol = $fields['protocol'] ?? null;
		if (!in_array($protocol, self::PROTOCOLS, true)) {
			throw new InvalidField('protocol', 'Select a protocol.');
		}
		$ported = in_array($protocol, self::PORT_PROTOCOLS, true);
		if (!$ported && array_intersect_key($fields, array_flip(self::PORT_FIELDS)) !== []) {
			throw new InvalidField('protocol', 'Ports apply to TCP, UDP and SCTP only.');
		}
		$description = $fields['description'] ?? null;
		if (array_key_exists('description', $fields) && !self::validDescription($description)) {
			throw new InvalidField('description', 'Use one line of up to 255 bytes.');
		}
		$filter = $fields['filter'] ?? null;
		if (array_key_exists('filter', $fields) && $filter !== self::RULES) {
			throw new InvalidField('filter', 'Select whether the forward permits its traffic or the firewall rules decide.');
		}
		foreach (['destination_not', 'source_not', 'no_redirect', 'no_sync'] as $flag) {
			if (array_key_exists($flag, $fields) && !is_bool($fields[$flag])) {
				throw new InvalidField($flag, 'Select whether this option applies.');
			}
		}
		$noRedirect = $fields['no_redirect'] ?? false;
		$destinationNot = $fields['destination_not'] ?? false;
		$sourceNot = $fields['source_not'] ?? false;
		$interface = $fields['interface'] ?? null;
		if (array_key_exists('interface', $fields) && (!is_string($interface) || !InterfaceBinding::validRole($interface))) {
			throw new InvalidField('interface', 'Select an assigned interface.');
		}
		$interface = $interface === 'wan' ? null : $interface;
		$destination = array_key_exists('destination', $fields) ? NatSelector::parse($fields['destination'], $family, 'destination')->value : null;
		foreach (['interface' => $interface !== null, 'destination' => $destination !== null, 'destination_not' => $destinationNot,
			'source_not' => $sourceNot, 'no_redirect' => $noRedirect] as $name => $used) {
			if ($used && $filter !== self::RULES) {
				throw new InvalidField($name, 'This option needs a forward on which the firewall rules decide.');
			}
		}
		if ($destinationNot && $destination === 'any') {
			throw new InvalidField('destination_not', 'Any destination cannot be inverted.');
		}
		$target = null;
		if ($noRedirect) {
			if (array_intersect_key($fields, ['target' => true, 'target_port' => true, 'target_port_alias' => true]) !== []) {
				throw new InvalidField('target', 'A no redirect exception has no target.');
			}
		} else {
			$target = self::target($fields['target'] ?? null, $family, $filter);
		}
		$reflection = $fields['reflection'] ?? null;
		if (array_key_exists('reflection', $fields) && !in_array($reflection, self::REFLECTION, true)) {
			throw new InvalidField('reflection', 'Use the system default, Pure NAT, NAT + Proxy or disable NAT reflection.');
		}
		if ($reflection === 'proxy' && ($family === NatSelector::INET6 || !in_array($protocol, ['tcp', 'udp', 'tcp/udp'], true))) {
			throw new InvalidField('reflection', 'NAT + Proxy reflection supports IPv4 TCP and UDP only.');
		}
		$publicAlias = self::portAlias($fields, 'public', $protocol);
		$sourcePortAlias = self::portAlias($fields, 'source', $protocol);
		$first = $ported && $publicAlias === null ? self::port($fields, 'public_port') : null;
		$last = $first !== null && array_key_exists('public_port_end', $fields) ? self::port($fields, 'public_port_end') : $first;
		$targetAlias = $fields['target_port_alias'] ?? null;
		if (array_key_exists('target_port_alias', $fields) && (!is_string($targetAlias) || !AliasGraph::validName($targetAlias)
			|| array_key_exists('target_port', $fields) || $protocol === 'sctp')) {
			throw new InvalidField('target_port_alias', 'Use one named port alias or a numeric target port.');
		}
		$targetPort = $ported && !$noRedirect && $targetAlias === null && ($publicAlias === null || array_key_exists('target_port', $fields))
			? self::port($fields, 'target_port') : null;
		if ($first !== null) {
			if ($last < $first) {
				throw new InvalidField('public_port_end', 'The last public port must be at least the first.');
			}
			if ($targetPort !== null) {
				self::translatedEnd($first, $last, $targetPort);
			}
		}
		$source = $sourceAlias = null;
		if (array_key_exists('source', $fields)) {
			$selector = NatSelector::parse($fields['source'], $family, 'source');
			if (InterfaceSelectors::stored($selector->value) && $filter !== self::RULES) {
				throw new InvalidField('source', 'This option needs a forward on which the firewall rules decide.');
			}
			$sourceAlias = $selector->alias();
			$source = $sourceAlias !== null || $selector->value === 'any' ? null : $selector->value;
		}
		if ($sourceNot && $source === null && $sourceAlias === null) {
			throw new InvalidField('source_not', 'Any source cannot be inverted.');
		}
		$vip = $fields['public_vip'] ?? null;
		if (array_key_exists('public_vip', $fields) && (!\FreeSense\Network\VirtualIp\VirtualIp::validId($vip) || $interface !== null || $destination !== null)) {
			throw new InvalidField('public_vip', 'Select a virtual address of the WAN.');
		}
		$rule = $fields['rule'] ?? null;
		if (array_key_exists('rule', $fields) && (!is_string($rule) || !TextFormat::Identifier128->accepts($rule) || $filter !== self::RULES || $noRedirect)) {
			throw new InvalidField('rule', 'Only a forward on which the firewall rules decide has an associated rule.');
		}
		return new self($id, $fields['enabled'], $family, $protocol, $description, $first, $last, $target, $targetPort, $targetAlias,
			$source, PortRange::fromFields($fields, 'source', null, false), $sourceAlias, $sourcePortAlias, $publicAlias, $vip,
			$filter, $interface, $destination, $destinationNot, $sourceNot, $noRedirect, $reflection, $fields['no_sync'] ?? false, $rule);
	}

	public static function validDescription(mixed $text): bool {
		return is_string($text) && $text !== '' && strlen($text) <= 255 && TextFormat::PrintableLine->accepts($text);
	}

	/**
	 * A host of the family, a host alias, or (translation only) an interface address or the loopback. IPv6 targets are global or
	 * unique local addresses: PF cannot redirect into a link-local scope.
	 */
	private static function target(mixed $value, string $family, ?string $filter): string {
		if (is_string($value) && str_starts_with($value, '@') && AliasGraph::validName(substr($value, 1))) {
			return $value;
		}
		if (InterfaceSelectors::stored($value) && str_starts_with($value, 'address:')) {
			if ($filter === self::RULES) {
				return $value;
			}
			throw new InvalidField('target', 'A firewall address as target needs a forward on which the firewall rules decide.');
		}
		if ($value === self::LOOPBACK[$family] && $filter === self::RULES) {
			return $value;
		}
		$v6 = $family === NatSelector::INET6;
		$ip = is_string($value) ? IpLiteral::parse($value) : null;
		if ($v6 ? $ip === null || $ip->prefix !== null || !$ip->isRoutedIpv6() : !is_string($value) || !TextFormat::Ipv4Unicast->accepts($value)) {
			throw new InvalidField('target', $v6
				? 'Enter a global or unique local IPv6 target or a host alias. Link-local targets cannot be redirected to.'
				: 'Enter a unicast IPv4 target address or a host alias.');
		}
		return $v6 ? $ip->selector() : $value;
	}

	/** Whether the forward itself permits what it translates. */
	public function permits(): bool {
		return $this->filter === null;
	}

	public function hasPorts(): bool {
		return in_array($this->protocol, self::PORT_PROTOCOLS, true);
	}

	private static function portAlias(array $fields, string $side, string $protocol): ?string {
		$key = $side . '_port_alias';
		if (!array_key_exists($key, $fields)) {
			return null;
		}
		if (!is_string($fields[$key]) || !AliasGraph::validName($fields[$key]) || $protocol === 'sctp'
			|| array_key_exists($side . '_port', $fields) || array_key_exists($side . '_port_end', $fields)) {
			throw new InvalidField($key, 'Use one named port alias or numeric ports.');
		}
		return $fields[$key];
	}

	private static function port(array $fields, string $key): int {
		$value = $fields[$key] ?? null;
		if (!PortRange::validPort($value)) {
			throw new InvalidField($key, 'Enter an integer port from 1 to 65535.');
		}
		return $value;
	}

	/** Compute a translated endpoint after the three scalar ports have passed their field checks. */
	public static function translatedEnd(int $publicFirst, int $publicLast, int $targetFirst): int {
		if ($publicLast < $publicFirst) {
			throw new InvalidField('public_port_end', 'The last public port must be at least the first.');
		}
		$end = $targetFirst + ($publicLast - $publicFirst);
		if ($end > PortRange::MAX) {
			throw new InvalidField('target_port', 'The translated range must end at or below port 65535.');
		}
		return $end;
	}

	public function targetEnd(): ?int {
		return $this->publicPortAlias === null && $this->targetFirst !== null
			? self::translatedEnd($this->publicFirst, $this->publicLast, $this->targetFirst) : $this->targetFirst;
	}

	/** The PF protocols, one rule each. */
	public function protocols(): array {
		return match (true) {
			$this->protocol === 'tcp/udp' => ['tcp', 'udp'],
			$this->protocol === 'icmp' && $this->family === NatSelector::INET6 => ['icmp6'],
			default => [$this->protocol],
		};
	}

	public function sourceAddress(): string {
		return $this->sourceAlias === null ? ($this->source ?? 'any') : '@' . $this->sourceAlias;
	}

	/** The source operand of a literal selector. */
	public function sourceSelector(): string {
		if ($this->sourceAlias !== null || $this->sourcePortAlias !== null) {
			throw new \LogicException('Resolve named source selectors against their approved alias sets first.');
		}
		return $this->sourceAddress() . ($this->sourcePorts?->render() ?? '');
	}

	public function sourceRanges(): array {
		return $this->sourcePorts === null ? [[1, PortRange::MAX]] : [[$this->sourcePorts->first, $this->sourcePorts->last]];
	}

	/** The translated ports of one public range. `$aliasPort` is the first port of a target alias. */
	public function targetRange(int $first, int $last, ?int $aliasPort = null): array {
		if ($this->targetPortAlias !== null) {
			// The same alias on both sides keeps each port; otherwise its first port receives everything (1.2).
			return $this->targetPortAlias === $this->publicPortAlias ? [$first, $last] : [$aliasPort, $aliasPort];
		}
		if ($this->publicPortAlias === null) {
			return [$this->targetFirst, $this->targetEnd()];
		}
		return $this->targetFirst === null ? [$first, $last] : [$this->targetFirst, $this->targetFirst];
	}

	public function hasSourcePorts(): bool {
		return $this->sourcePorts !== null || $this->sourcePortAlias !== null;
	}

	public function fields(): array {
		$row = ['id' => $this->id, 'enabled' => $this->enabled];
		if ($this->family !== NatSelector::INET) {
			$row['family'] = $this->family;
		}
		$row['protocol'] = $this->protocol;
		if ($this->description !== null) {
			$row['description'] = $this->description;
		}
		if ($this->publicPortAlias !== null) {
			$row['public_port_alias'] = $this->publicPortAlias;
		} elseif ($this->publicFirst !== null) {
			$row['public_port'] = $this->publicFirst;
		}
		if ($this->publicFirst !== $this->publicLast) {
			$row['public_port_end'] = $this->publicLast;
		}
		if ($this->target !== null) {
			$row['target'] = $this->target;
		}
		if ($this->targetFirst !== null) {
			$row['target_port'] = $this->targetFirst;
		}
		if ($this->targetPortAlias !== null) {
			$row['target_port_alias'] = $this->targetPortAlias;
		}
		if ($this->source !== null || $this->sourceAlias !== null) {
			$row['source'] = $this->sourceAddress();
		}
		if ($this->sourcePortAlias !== null) {
			$row['source_port_alias'] = $this->sourcePortAlias;
		}
		if ($this->publicVip !== null) {
			$row['public_vip'] = $this->publicVip;
		}
		$row += $this->sourcePorts?->fields('source') ?? [];
		return $row + array_filter(['filter' => $this->filter, 'interface' => $this->interface, 'destination' => $this->destination,
			'destination_not' => $this->destinationNot ?: null, 'source_not' => $this->sourceNot ?: null,
			'no_redirect' => $this->noRedirect ?: null, 'reflection' => $this->reflection, 'no_sync' => $this->noSync ?: null,
			'rule' => $this->rule], static fn(mixed $value): bool => $value !== null);
	}
}
