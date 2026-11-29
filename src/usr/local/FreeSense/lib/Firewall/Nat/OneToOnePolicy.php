<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Nat;

use FreeSense\Firewall\Aliases\AliasTables;
use FreeSense\Firewall\ForwardPolicy;
use FreeSense\Firewall\PacketTagPolicy;
use DOMDocument;
use DomainException;
use FreeSense\Firewall\PfOptions\NatReflection;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\LanAddress;
use InvalidArgumentException;

/** An immutable bidirectional address transform. PF permissions remain in the ordinary filter program. */
final readonly class OneToOnePolicy {
	private const array INPUT = ['lan_device', 'wan_device', 'lan_cidr', 'wan_cidr', 'devices', 'reflect', 'aliases', 'entries'];
	private const int MAX_LINES = 16384;
	public AliasTables $tables;

	/** @param list<OneToOneMapping> $rows */
	private function __construct(public array $input, private array $rows) {
		$this->tables = new AliasTables($input['aliases'] ?? [],
			array_map(static fn(array $row): array => ['source' => 'any', 'destination' => $row['destination']], $input['entries']));
	}

	public static function fromInput(mixed $input): self {
		if (!is_array($input) || array_diff(array_keys($input), self::INPUT) || !is_array($input['entries'] ?? null) || !$input['entries']
			|| array_any(['devices', 'reflect', 'aliases'], static fn(string $key): bool => array_key_exists($key, $input) && (!is_array($input[$key]) || !$input[$key]))) {
			throw new InvalidArgumentException('Expected nonempty 1:1 mappings.');
		}
		foreach (['lan', 'wan'] as $role) {
			$device = $input[$role . '_device'] ?? null;
			if (!is_string($device) || !InterfaceBinding::validDevice($device)) {
				throw new InvalidArgumentException('Expected the interface devices of the 1:1 mappings.');
			}
			if (isset($input[$role . '_cidr']) && LanAddress::parse($input[$role . '_cidr'])[1] === null) {
				throw new InvalidArgumentException('Expected a static interface prefix.');
			}
		}
		if ($input['lan_device'] === $input['wan_device']
			|| array_any($input['devices'] ?? [], static fn(mixed $device): bool => !is_string($device) || !InterfaceBinding::validDevice($device))
			|| array_any($input['reflect'] ?? [], static fn(mixed $link): bool => !is_array($link) || array_keys($link) !== [0, 1, 2]
				|| !is_string($link[0]) || !InterfaceBinding::validDevice($link[0]) || !is_string($link[1])
				|| ($link[1] !== '' && NatSelector::literal($link[1], NatSelector::INET) === null) || !is_bool($link[2]))) {
			throw new InvalidArgumentException('Invalid 1:1 interface bindings.');
		}
		$rows = [];
		foreach (OneToOneMappings::normalize($input['entries']) as $fields) {
			if (!$fields['enabled']) throw new InvalidArgumentException('Confirmed 1:1 entries must be enabled.');
			$row = OneToOneMapping::fromFields($fields);
			$row->requireLinks($input);
			$rows[] = $row;
		}
		if (array_map(static fn(OneToOneMapping $row): array => $row->fields, $rows) !== $input['entries']) {
			throw new InvalidArgumentException('Expected canonical 1:1 mappings.');
		}
		return new self($input, $rows);
	}

	private function device(string $role): string {
		return match ($role) {
			'lan' => $this->input['lan_device'], 'wan' => $this->input['wan_device'],
			default => $this->input['devices'][$role] ?? throw new InvalidArgumentException('A 1:1 mapping names an interface that is not bound.'),
		};
	}

	public function requirePolicyLinks(?string $lan, ?string $wan, ?OutboundNat $outbound, ?ForwardPolicy $forwards): void {
		$input = $this->input;
		if ($input['lan_device'] !== $lan || ($wan !== null && $input['wan_device'] !== $wan)
			|| ($outbound !== null && isset($input['lan_cidr']) && $outbound->network !== LanAddress::network($input['lan_cidr']))
			|| ($forwards !== null && ($forwards->input['wan_device'] !== $input['wan_device'] || $forwards->input['lan_device'] !== $input['lan_device']))) {
			throw new InvalidArgumentException('All translations must use the same LAN and WAN bindings.');
		}
	}

	public function requireAssignments(DOMDocument $doc): void {
		foreach (['lan' => $this->input['lan_device'], 'wan' => $this->input['wan_device']] + ($this->input['devices'] ?? []) as $role => $device) {
			$binding = InterfaceBinding::forRole($doc, $role);
			if ($binding->device !== $device || (isset($this->input[$role . '_cidr']) && implode('/', $binding->configuredStaticIpv4()) !== $this->input[$role . '_cidr'])) {
				throw new DomainException('The confirmed 1:1 interface assignments have changed.');
			}
		}
	}

	public function requireDevices(array $devices): void {
		foreach (['lan', 'wan'] as $role) {
			if (isset($this->input[$role . '_cidr'])) {
				[$address, $prefix] = explode('/', $this->input[$role . '_cidr']);
				InterfaceBinding::requireStaticIpv4($devices, $this->input[$role . '_device'], $address, (int)$prefix);
			}
		}
		foreach ($devices as $device => $link) {
			foreach ([...($link['inet'] ?? []), ...($link['inet6'] ?? [])] as $entry) {
				if (IpLiteral::parse($entry['address'] ?? '') !== null) {
					$this->requireLocalAddress($device, $entry['address']);
				}
			}
		}
	}

	public function requireLocalAddress(string $device, string $host): void {
		$ip = IpLiteral::parse($host);
		foreach ($this->rows as $row) {
			if ($row->exception()) {
				continue;
			}
			if ($row->internal?->overlaps($ip) || ($device !== $this->device($row->fields['interface'] ?? 'wan') && $row->external?->overlaps($ip))) {
				throw new DomainException('A 1:1 mapping conflicts with a local interface address.');
			}
		}
	}

	/** @return array{string,string} the internal and destination operands with their inversion */
	private function operands(OneToOneMapping $row): array {
		$device = fn(string $role): string => $this->device($role);
		$operand = fn(string $value): string => NatSelector::parse($value, $row->family, 'mappings')->operand($this->tables, $device);
		return [(($row->fields['internal_not'] ?? false) ? '! ' : '') . $operand($row->fields['internal']),
			(($row->fields['destination_not'] ?? false) ? '! ' : '') . $operand($row->fields['destination'])];
	}

	/**
	 * Reflection of the inbound side for internal hosts (the per mapping choice wins over the system default): a redirect from
	 * each internal device to the internal address and, with the helper, the translation of the replies. Inverted internal
	 * addresses are not reflected, as in 1.2.
	 */
	public function reflect(NatReflection $reflection): string {
		$rdr = '';
		$loops = $nat = [];
		$device = fn(string $role): string => $this->device($role);
		foreach ($this->rows as $row) {
			$choice = $row->fields['reflection'] ?? null;
			if ($row->exception() || $choice === 'disable' || ($choice === null && !$reflection->oneToOne)
				|| ($row->fields['internal_not'] ?? false) || $row->fields['internal'] === 'any') {
				continue;
			}
			[$internal, $destination] = $this->operands($row);
			$family = $row->family;
			foreach ($this->input['reflect'] ?? [] as [$link, $network, $ipv6]) {
				if ($family === NatSelector::INET ? $network === '' : !$ipv6) {
					continue;
				}
				$source = $family === NatSelector::INET ? $network : "($link:network)";
				$rdr .= "rdr on $link $family from $destination to {$row->target($device)} -> $internal bitmask\n";
				$loops["no nat on $link $family from ($link) to $source\n"] = true;
				$nat["nat on $link $family from $source to $internal -> " . ($family === NatSelector::INET ? "($link)" : "($link:0)") . "\n"] = true;
			}
		}
		return $rdr . ($reflection->helper && $nat ? implode('', array_keys($loops)) . implode('', array_keys($nat)) : '');
	}

	public function render(?PacketTagPolicy $tags): string {
		$variants = $tags?->translationVariants() ?? [''];
		if (count($this->rows) * count($variants) > self::MAX_LINES) throw new InvalidArgumentException('The tagged 1:1 policy exceeds the native clause limit.');
		$text = '';
		$links = $this->input;
		// PF ignores the inline comment. The reviewed digest includes both assignments, including subnet-only changes.
		$binding = " # LAN {$links['lan_device']} " . ($links['lan_cidr'] ?? '-') . " WAN {$links['wan_device']} " . ($links['wan_cidr'] ?? '-');
		$device = fn(string $role): string => $this->device($role);
		foreach ($this->rows as $row) {
			[$from, $to] = $this->operands($row);
			$on = $this->device($row->fields['interface'] ?? 'wan');
			foreach ($variants as $match) {
				$line = $row->exception() ? "no binat on $on {$row->family} from $from to $to$match"
					: "binat on $on {$row->family} from $from to $to$match -> {$row->target($device)}";
				$text .= "$line$binding\n";
				$binding = '';
			}
		}
		return $text;
	}
}
