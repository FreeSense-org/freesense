<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Nat;

use FreeSense\Firewall\ForwardPolicy;
use FreeSense\Firewall\PacketTagPolicy;
use DomainException;
use FreeSense\Firewall\PfOptions\NatReflection;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\Interfaces\LanAddress;
use InvalidArgumentException;

/** An immutable bidirectional address transform. PF permissions remain in the ordinary filter program. */
final readonly class OneToOnePolicy {
	private function __construct(public StaticNatLinks $links, public array $input, private array $rows) {}

	public static function fromInput(mixed $input): self {
		if (!is_array($input) || !is_array($input['entries'] ?? null) || !$input['entries']) {
			throw new InvalidArgumentException('Expected nonempty 1:1 mappings.');
		}
		$links = StaticNatLinks::fromInput(array_diff_key($input, ['entries'=>true]));
		$rows = [];
		foreach (OneToOneMappings::normalize($input['entries']) as $fields) {
			if (!$fields['enabled']) throw new InvalidArgumentException('Confirmed 1:1 entries must be enabled.');
			$row = OneToOneMapping::fromFields($fields);
			$row->requireLinks($links);
			$rows[] = $row;
		}
		if (array_map(static fn(OneToOneMapping $row): array => $row->fields, $rows) !== $input['entries']) {
			throw new InvalidArgumentException('Expected canonical 1:1 mappings.');
		}
		return new self($links, $input, $rows);
	}

	public function requirePolicyLinks(?string $lan, ?string $wan, ?OutboundNat $outbound, ?string $dhcp, ?ForwardPolicy $forwards): void {
		$input = $this->links->input;
		if ($input['lan_device'] !== $lan || ($wan !== null && $input['wan_device'] !== $wan) || $dhcp !== null
			|| ($outbound !== null && $outbound->network !== LanAddress::network($input['lan_cidr']))
			|| ($forwards !== null && array_intersect_key($forwards->input, $input) != $input)) {
			throw new InvalidArgumentException('All translations must use the same LAN and static WAN bindings.');
		}
	}

	public function requireDevices(array $devices): void {
		$this->links->requireDevices($devices);
		foreach ($devices as $device => $link) {
			foreach ($link['inet'] ?? [] as $ip) {
				$this->requireLocalAddress($device, $ip['address']);
			}
		}
	}

	public function requireLocalAddress(string $device, string $host): void {
		$ip = IpLiteral::parse($host);
		foreach ($this->rows as $row) {
			if ($row->internal->overlaps($ip) || ($device !== $this->links->input['wan_device'] && $row->external->overlaps($ip))) {
				throw new DomainException('A 1:1 mapping conflicts with a local interface address.');
			}
		}
	}

	/**
	 * Reflection of the inbound side of the mappings for LAN hosts: a redirect from the LAN device to the internal address
	 * and, with the helper, the outbound translation for the replies. Empty unless enabled.
	 */
	public function reflect(NatReflection $reflection): string {
		if (!$reflection->oneToOne) {
			return '';
		}
		$lan = $this->links->input['lan_device'];
		$network = LanAddress::network($this->links->input['lan_cidr']);
		$rdr = $nat = '';
		foreach ($this->rows as $row) {
			$internal = $row->fields['internal'];
			$rdr .= "rdr on $lan inet from {$row->fields['destination']} to {$row->external->selector()} -> $internal bitmask
";
			$nat .= "nat on $lan inet from $network to $internal -> ($lan)
";
		}
		return $rdr . ($reflection->helper ? "no nat on $lan inet from ($lan) to $network
" . $nat : '');
	}

	public function render(?PacketTagPolicy $tags): string {
		$variants = $tags?->translationVariants() ?? [''];
		if (count($this->rows) * count($variants) > 4096) throw new InvalidArgumentException('The tagged 1:1 policy exceeds 4096 native clauses.');
		$text = '';
		$links = $this->links->input;
		// PF ignores the inline comment. The reviewed digest includes both assignments, including subnet-only changes.
		$binding = " # LAN {$links['lan_device']} {$links['lan_cidr']} WAN {$links['wan_device']} {$links['wan_cidr']}";
		foreach ($this->rows as $row) {
			$from = $row->fields['internal'];
			$to = $row->fields['destination'];
			$target = $row->external->selector();
			foreach ($variants as $match) {
				$text .= "binat on {$links['wan_device']} inet from $from to $to$match -> $target$binding\n";
				$binding = '';
			}
		}
		return $text;
	}
}
