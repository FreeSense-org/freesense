<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use FreeSense\Firewall\Activation\FsFilterSyntax;
use FreeSense\Firewall\Aliases\AliasGraph;
use FreeSense\Firewall\Aliases\AliasTables;
use FreeSense\Firewall\Aliases\PortRange;
use FreeSense\Firewall\Automatic\LocalBroadcastRule;
use FreeSense\Firewall\Automatic\LocalMulticastRule;
use FreeSense\Firewall\Schedules\Schedule;
use FreeSense\Firewall\Shaper\RuleShaping;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/* Validate one ordered firewall rule and preserve its canonical editable fields. */
final readonly class PolicyRule {
	private const array ACTIONS = ['pass', 'block', 'reject'];
	/** Protocols without ports beyond TCP and UDP use their /etc/protocols names, which PF prints back unchanged. */
	public const array PROTOCOLS = ['any', 'tcp', 'udp', 'tcp/udp', 'icmp', 'esp', 'ah', 'gre', 'etherip', 'ipencap', 'ipv6', 'igmp', 'pim', 'ospf', 'sctp', 'carp', 'pfsync'];
	/** The protocols a rule can match ports of (1.2 `get_ipprotocols('portsonly')`). */
	public const array PORT_PROTOCOLS = ['tcp', 'udp', 'tcp/udp', 'sctp'];
	private const array PORT_FIELDS = ['source_port', 'source_port_end', 'destination_port', 'destination_port_end'];
	private const array HOST_FIELD = ['type' => 'ipMatch', 'required' => true];

	public static function fieldSchema(): array {
		static $schema = ['action' => ['type' => 'enum', 'choices' => [...self::ACTIONS, 'match'], 'required' => true],
			'family' => ['type' => 'enum', 'choices' => [...array_column(RuleFamily::cases(), 'value'), self::DUAL], 'required' => false],
			'traffic' => ['type' => 'enum', 'choices' => [...LocalMulticastRule::TRAFFIC, ...LocalBroadcastRule::TRAFFIC, 'floating'], 'required' => false],
			'direction' => ['type' => 'enum', 'choices' => ['in', 'out', 'any'], 'required' => false],
			'quick' => ['type' => 'boolean', 'required' => false],
			'interfaces' => ['type' => 'list', 'minItems' => 0, 'maxItems' => FloatingScope::MAX_INTERFACES, 'unique' => true, 'required' => false,
				'items' => ['type' => 'string', 'maxBytes' => 38]],
			'source_port_alias' => ['type' => 'portAlias', 'required' => false],
			'destination_port_alias' => ['type' => 'portAlias', 'required' => false],
			'interface' => ['type' => 'assignedRole', 'required' => false],
			'log' => ['type' => 'boolean', 'required' => false],
			'gateway' => ['type'=>'string','format'=>'routingGatewayRef','maxBytes'=>32,'required'=>false],
			'gateway_group' => ['type'=>'string','format'=>'identifier128','maxBytes'=>32,'required'=>false],
			'gateway_unavailable' => ['type'=>'enum','choices'=>GatewayRuleRoutes::UNAVAILABLE,'required'=>false],
			'description' => RuleDescription::FIELD,
			// The 1.2 element name. Empty means no schedule; an omitted field keeps the saved one (StoredPolicy).
			'sched' => ['type' => 'string', 'maxBytes' => 31, 'required' => false],
			'tag' => PacketTag::NAME, 'tagged' => PacketTag::NAME, 'nottagged' => ['type'=>'boolean', 'required'=>false],
			'source' => self::HOST_FIELD, 'destination' => self::HOST_FIELD,
			'source_not' => ['type' => 'boolean', 'required' => false], 'destination_not' => ['type' => 'boolean', 'required' => false],
			'protocol' => ['type' => 'enum', 'choices' => self::PROTOCOLS, 'required' => false], 'icmp_types' => IcmpTypes::schema()]
			+ array_fill_keys(self::PORT_FIELDS, ['type' => 'integer', 'min' => PortRange::MIN, 'max' => PortRange::MAX, 'required' => false])
			+ ['nat64' => \FreeSense\Firewall\Nat\Nat64::FIELD] + RuleOptions::fieldSchema() + RuleShaping::fieldSchema();
		return $schema;
	}

	/** The stored family of a rule that matches IPv4 and IPv6 alike (pinned `ipprotocol` inet46); the compiled policy holds one rule per family. */
	public const string DUAL = 'inet46';

	private function __construct(public string $action, public string $source, public string $destination,
		public RuleFamily $family, public string $protocol, public ?PortRange $sourcePort, public ?PortRange $destinationPort,
		public ?IcmpTypes $icmpTypes, public bool $log, public LocalMulticastRule|LocalBroadcastRule|null $local,
		public string $interface, public ?FloatingScope $floating, public array $portAliases, public ?PacketTag $tags, public ?RuleDescription $description,
		public ?string $gatewayGroup, public ?string $gatewayUnavailable, public ?string $gateway, public bool $sourceNot, public bool $destinationNot,
		public ?string $schedule, public ?RuleOptions $options, public ?string $nat64 = null, public ?RuleShaping $shaping = null,
		/** The IPv6 half of a rule stored with the family IPv4+IPv6; `null` for an ordinary rule. */
		public ?self $mate = null) {}

	public function routingTarget(): ?string {
		return $this->gateway === null ? $this->gatewayGroup : 'gateway:'.$this->gateway;
	}

	public static function fromRecord(mixed $rule, int $number, bool $fromXml = false, ?string $id = null, ?self $mate = null): self {
		if (!is_array($rule) || array_diff_key($rule, self::fieldSchema()) !== []) {
			throw new InvalidArgumentException("Rule $number must be a rule object with supported fields.");
		}
		$floating = null;
		if (($rule['traffic'] ?? null) === 'floating') {
			if (array_key_exists('interface', $rule)) {
				throw new InvalidArgumentException("Rule $number requires the floating interfaces list.");
			}
			if ($fromXml && isset($rule['interfaces']) && is_string($rule['interfaces'])) {
				$rule['interfaces'] = $rule['interfaces'] === '' ? [] : explode(',', $rule['interfaces'], FloatingScope::MAX_INTERFACES + 1);
			}
			$floating = FloatingScope::fromFields($rule);
		} elseif (array_intersect(['interfaces', 'direction', 'quick'], array_keys($rule))) {
			throw new InvalidArgumentException("Rule $number has fields reserved for floating rules.");
		}
		// Match applies its options and lets evaluation continue. 1.2 offers it on the floating tab; a rule on another tab keeps it.
		if (!in_array($rule['action'] ?? null, [...self::ACTIONS, 'match'], true)) {
			throw new InvalidArgumentException("Rule $number has an unsupported action for its traffic selection.");
		}
		if (array_key_exists('log', $rule) && !is_bool($rule['log'])) {
			throw new InvalidArgumentException("Rule $number log must be true or false.");
		}
		if (($rule['family'] ?? null) === self::DUAL) {
			return self::dual($rule, $number, $fromXml, $id);
		}
		$selected = array_key_exists('family', $rule) ? $rule['family'] : RuleFamily::Ipv4->value;
		$family = is_string($selected) ? RuleFamily::tryFrom($selected) : null;
		if ($family === null) {
			throw new InvalidArgumentException("Rule $number requires an IPv4 or IPv6 address family.");
		}
		$protocol = array_key_exists('protocol', $rule) ? $rule['protocol'] : 'any';
		if (!in_array($protocol, self::PROTOCOLS, true)) {
			throw new InvalidArgumentException("Rule $number requires a supported IP protocol.");
		}
		$sourcePort = PortRange::fromFields($rule, 'source', $number, $fromXml);
		$destinationPort = PortRange::fromFields($rule, 'destination', $number, $fromXml);
		$aliases = [];
		foreach (['source', 'destination'] as $side) {
			$field = $side . '_port_alias';
			if (!array_key_exists($field, $rule)) {
				continue;
			}
			if (!is_string($rule[$field]) || !AliasGraph::validName($rule[$field])
				|| !in_array($rule['traffic'] ?? 'transit', ['transit', 'floating'], true)
				|| !in_array($protocol, ['tcp', 'udp', 'tcp/udp'], true) || isset($rule[$side . '_port'])) {
				throw new InvalidArgumentException("Rule $number requires a single named or numeric selector per transport port.");
			}
			$aliases[$field] = $rule[$field];
		}
		$local = in_array($rule['traffic'] ?? null, LocalBroadcastRule::TRAFFIC, true)
			? LocalBroadcastRule::fromFields($rule, $family, $destinationPort, $number)
			: ($floating === null ? LocalMulticastRule::fromFields($rule, $family, $destinationPort, $number) : null);
		if ($local !== null && $rule['action'] === 'match') {
			throw new InvalidArgumentException("Rule $number has an unsupported action for its traffic selection.");
		}
		if ($local === null) {
			if (array_key_exists('interface', $rule) && (!is_string($rule['interface'])
				|| (!InterfaceBinding::validRole($rule['interface']) && !GroupLinks::validSelector($rule['interface'])
				&& !IngressLinks::builtin($rule['interface'])))) {
				throw new InvalidArgumentException("Rule $number interface requires an assigned interface or a saved group.");
			}
			foreach (['source', 'destination'] as $field) {
				if (!$family->accepts($rule[$field] ?? null)) {
					throw new InvalidArgumentException("Rule $number $field requires any, an @alias, or a host or network of its selected family.");
				}
			}
		}
		$negated = [];
		foreach (['source', 'destination'] as $side) {
			$negated[$side] = $rule[$side . '_not'] ?? false;
			if (!is_bool($negated[$side]) || ($negated[$side] && ($local !== null || ($rule[$side] ?? 'any') === 'any'))) {
				throw new InvalidArgumentException("Rule $number can invert only a $side address, network or alias of an ordinary or floating rule.");
			}
		}
		if (!in_array($protocol, self::PORT_PROTOCOLS, true) && ($sourcePort !== null || $destinationPort !== null)) {
			throw new InvalidArgumentException("Rule $number requires TCP, UDP or SCTP when matching ports.");
		}
		$types = null;
		if (array_key_exists('icmp_types', $rule)) {
			if ($protocol !== 'icmp') {
				throw new InvalidArgumentException("Rule $number icmp_types requires the ICMP protocol.");
			}
			$types = IcmpTypes::parse($rule['icmp_types'], $fromXml, $number);
		}
		$gatewayGroup = $rule['gateway_group'] ?? null;
		$gateway = $rule['gateway'] ?? null;
		if (array_key_exists('gateway',$rule) && array_key_exists('gateway_group',$rule)) throw new InvalidArgumentException("Rule $number must choose one routing target.");
		$unavailable = $rule['gateway_unavailable'] ?? null;
		if (array_key_exists('gateway_group',$rule) || array_key_exists('gateway',$rule) || array_key_exists('gateway_unavailable',$rule)) {
			if (($gatewayGroup === '' || $gateway === '') && !array_key_exists('gateway_unavailable',$rule)) {
				$gateway = $gatewayGroup = null;
			} elseif (($gateway !== null ? !is_string($gateway) || !\FreeSense\Network\Routing\StaticRoute::validGateway($gateway)
				: !is_string($gatewayGroup) || !TextFormat::Identifier128->accepts($gatewayGroup))
				|| !in_array($unavailable,GatewayRuleRoutes::UNAVAILABLE,true) || $rule['action'] !== 'pass'
				|| $local !== null || IngressLinks::builtin($rule['interface'] ?? 'lan')) {
				throw new InvalidArgumentException("Rule $number requires one approved gateway or group and an unavailable action on a pass rule of an assigned interface, group or floating rule.");
			}
			// 1.2: a floating rule routes in one direction only.
			if ($floating !== null && $floating->direction === 'any') {
				throw new \FreeSense\Validation\InvalidField('direction', "Rule $number can use a gateway on a floating rule only with the direction in or out.");
			}
		}
		$schedule = $rule['sched'] ?? '';
		if ($schedule !== '' && !Schedule::validName($schedule)) {
			throw new InvalidArgumentException("Rule $number requires the name of a schedule, or none.");
		}
		$nat64 = ($rule['nat64'] ?? '') === '' ? null : $rule['nat64'];
		if ($nat64 !== null && (!\FreeSense\Firewall\Nat\Nat64::valid($nat64) || $rule['action'] !== 'pass' || $family !== RuleFamily::Ipv6
			|| $local !== null || ($floating !== null && $floating->direction !== 'in') || $negated['destination'])) {
			throw new \FreeSense\Validation\InvalidField('nat64', "Rule $number can translate NAT64 only as an IPv6 pass on an interface, group or inbound floating rule, "
				. 'from auto, an interface address, an IPv4 address or subnet.');
		}
		$options = RuleOptions::fromFields($rule, $protocol, $local !== null, $fromXml, $number);
		if ($options?->synproxy() && ($gateway !== null || $gatewayGroup !== null)) {
			throw new \FreeSense\Validation\InvalidField('state_type', "Rule $number can use SYN proxy only with the default gateway.");
		}
		return new self($rule['action'], $rule['source'], $rule['destination'], $family, $protocol, $sourcePort, $destinationPort,
			$types, $rule['log'] ?? false, $local, $rule['interface'] ?? 'lan', $floating, $aliases, PacketTag::fromFields($rule, $local !== null),
			RuleDescription::fromFields($rule, $id), $gatewayGroup, $unavailable, $gateway,
			$negated['source'], $negated['destination'], $schedule === '' ? null : $schedule,
			$options, $nat64, RuleShaping::fromFields($rule, $local !== null, $number), $mate);
	}

	/**
	 * A rule for both families: each half must pass its own validation, so a host or network literal (one family only), a client pool
	 * (IPv4 only), NAT64 (IPv6 only), a routing gateway (one family) and the local multicast and broadcast kinds are refused with the reason.
	 */
	private static function dual(array $rule, int $number, bool $fromXml, ?string $id): self {
		if (in_array($rule['traffic'] ?? null, [...LocalBroadcastRule::TRAFFIC, 'local-in', 'local-out'], true) || ($rule['nat64'] ?? '') !== '' || ($rule['gateway'] ?? '') !== '' || ($rule['gateway_group'] ?? '') !== '') {
			throw new InvalidArgumentException("Rule $number cannot match both IPv4 and IPv6: choose one family for this kind of rule.");
		}
		try {
			$ipv6 = self::fromRecord(array_replace($rule, ['family' => RuleFamily::Ipv6->value]), $number, $fromXml, $id);
			return self::fromRecord(array_replace($rule, ['family' => RuleFamily::Ipv4->value]), $number, $fromXml, $id, $ipv6);
		} catch (InvalidArgumentException $error) {
			throw new InvalidArgumentException($error->getMessage() . ' (IPv4+IPv6 takes any, an @alias or an interface selector that exists in both families.)', previous: $error);
		}
	}

	/** Whether the rule is stored for IPv4 and IPv6 together. */
	public function isDual(): bool {
		return $this->mate !== null;
	}

	/** The rules the compiled policy holds for this one: itself, or its IPv4 and IPv6 halves. @return list<self> */
	public function expand(): array {
		if ($this->mate === null) {
			return [$this];
		}
		return [$this, $this->mate];
	}

	public function compiledRecord(): array {
		return ($this->description?->id === null ? [] : ['id' => $this->description->id]) + $this->record();
	}

	public function record(): array {
		$fields = ['action' => $this->action, 'source' => $this->source, 'destination' => $this->destination];
		if ($this->sourceNot) $fields['source_not'] = true;
		if ($this->destinationNot) $fields['destination_not'] = true;
		if ($this->schedule !== null) $fields['sched'] = $this->schedule;
		if ($this->nat64 !== null) $fields['nat64'] = $this->nat64;
		if ($this->gateway !== null) $fields += ['gateway'=>$this->gateway,'gateway_unavailable'=>$this->gatewayUnavailable];
		if ($this->gatewayGroup !== null) {
			$fields += ['gateway_group'=>$this->gatewayGroup,'gateway_unavailable'=>$this->gatewayUnavailable];
		}
		if ($this->description !== null) {
			$fields['description'] = $this->description->text;
		}
		if ($this->floating !== null) {
			$fields += ['traffic' => 'floating', 'direction' => $this->floating->direction,
				'quick' => $this->floating->quick, 'interfaces' => $this->floating->interfaces];
		} elseif ($this->local !== null) {
			$fields += ['traffic' => $this->local->traffic, 'interface' => $this->local->interface];
		} elseif ($this->interface !== 'lan') {
			$fields['interface'] = $this->interface;
		}
		if ($this->mate !== null) {
			$fields['family'] = self::DUAL;
		} elseif ($this->family !== RuleFamily::Ipv4) {
			$fields['family'] = $this->family->value;
		}
		if ($this->protocol !== 'any') {
			$fields['protocol'] = $this->protocol;
		}
		if ($this->icmpTypes !== null) {
			$fields['icmp_types'] = $this->icmpTypes->codes;
		}
		if ($this->log) {
			$fields['log'] = true;
		}
		return $fields + $this->portAliases + ($this->sourcePort?->fields('source') ?? []) + ($this->destinationPort?->fields('destination') ?? []) + ($this->tags?->record() ?? [])
			+ ($this->options?->record() ?? []) + ($this->shaping?->record() ?? []);
	}

	/** The protocol of one compiled line: a combined TCP and UDP rule renders each on its own. */
	public function lineProtocol(string $line): string {
		if ($this->protocol !== 'tcp/udp') {
			return $this->protocol;
		}
		return str_contains($line, ' proto udp ') ? 'udp' : 'tcp';
	}

	private function portOperands(string $side, ?PortRange $range, string $protocol, AliasTables $tables): array {
		$name = $this->portAliases[$side . '_port_alias'] ?? null;
		if ($name === null) {
			return [$range?->render() ?? ''];
		}
		$intervals = $tables->portSets[$name][$protocol] ?? throw new InvalidArgumentException('Missing port alias membership.');
		return array_map(static fn(array $bounds): string => PortRange::renderBounds(...$bounds), $intervals);
	}

	/** Expand a combined match in place so neither protocol crosses the next ordered rule. */
	public function matches(AliasTables $tables): array {
		$protocols = $this->protocol === 'tcp/udp' ? ['tcp', 'udp'] : [$this->protocol];
		foreach ([$this->source, $this->destination] as $selector) {
			if (InterfaceSelectors::stored($selector)) {
				throw new InvalidArgumentException('An interface network or address must be resolved against the interfaces before it is compiled.');
			}
		}
		$source = ($this->sourceNot ? '! ' : '') . $tables->operand($this->source);
		$destination = ($this->destinationNot ? '! ' : '') . $tables->operand($this->destination);
		$result = [];
		$bytes = 0;
		foreach ($protocols as $protocol) {
			$native = $this->family === RuleFamily::Ipv6 && $protocol === 'icmp' ? 'ipv6-icmp' : $protocol;
			$proto = $native === 'any' ? '' : " proto $native";
			if ($this->portAliases) {
				$sources = $this->portOperands('source', $this->sourcePort, $protocol, $tables);
				$destinations = $this->portOperands('destination', $this->destinationPort, $protocol, $tables);
				foreach ($sources as $src) {
					foreach ($destinations as $dst) {
						$line = "{$this->family->value}$proto from $source$src{$this->options?->source()} to $destination$dst";
						$bytes += strlen($line) + 1;
						if ($bytes > FsFilterSyntax::MAX_RULE_BYTES) {
							throw new InvalidArgumentException('Expanded port aliases exceed the native policy size limit.');
						}
						$result[] = $line;
					}
				}
				continue;
			}
			$match = "{$this->family->value}$proto from $source" . ($this->sourcePort?->render() ?? '') . $this->options?->source()
				. " to $destination" . ($this->destinationPort?->render() ?? '');
			// FreeBSD expands ICMP sets to one kernel rule per type. Emit that order for exact native readback.
			foreach ($this->icmpTypes?->suffixes($this->family) ?? [''] as $suffix) {
				$result[] = $match . $suffix;
			}
		}
		return $result;
	}

}
