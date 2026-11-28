<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Nic;

/** One interface as the kernel reports it: link, MTU, MAC, capabilities and enabled options. */
final readonly class NicLink {
	/** ifconfig capability name => the flag name `ifconfig <dev> <flag>` takes. */
	public const array FLAGS = [
		'RXCSUM' => 'rxcsum', 'TXCSUM' => 'txcsum', 'RXCSUM_IPV6' => 'rxcsum6', 'TXCSUM_IPV6' => 'txcsum6',
		'TSO4' => 'tso4', 'TSO6' => 'tso6', 'LRO' => 'lro', 'VLAN_HWTAGGING' => 'vlanhwtag',
		'VLAN_HWCSUM' => 'vlanhwcsum', 'VLAN_HWFILTER' => 'vlanhwfilter', 'VLAN_HWTSO' => 'vlanhwtso',
		'WOL_MAGIC' => 'wol_magic', 'IPSEC' => 'ipsec', 'JUMBO_MTU' => 'jumbomtu',
	];

	/**
	 * @param list<string> $capabilities ifconfig names as reported (RXCSUM, TSO4, ...)
	 * @param list<string> $enabled ifconfig names of the enabled options
	 */
	public function __construct(
		public string $device,
		public ?int $mtu,
		public string $mac,
		public bool $up,
		public ?string $media,
		public array $capabilities,
		public array $enabled,
	) {}

	/**
	 * One row of the kernel interface facts. The media text is the active medium as ifconfig shows it in
	 * parentheses, for example `1000baseT <full-duplex>`; the link is up when the medium reports an active
	 * status, or, for a device without a medium, when it is UP and RUNNING.
	 * @param array<string,mixed> $row
	 */
	public static function fromFact(array $row): self {
		$flags = array_values(array_filter((array)($row['flags'] ?? []), is_string(...)));
		$media = is_array($row['media'] ?? null) ? $row['media'] : null;
		$subtype = is_string($media['subtype'] ?? null) ? trim($media['subtype']) : '';
		$options = array_values(array_filter((array)($media['options'] ?? []), is_string(...)));
		$text = $subtype === '' ? null : $subtype . ($options === [] ? '' : ' <' . implode(',', $options) . '>');
		$running = in_array('UP', $flags, true) && (in_array('RUNNING', $flags, true) || in_array('LOWER_UP', $flags, true));
		$status = is_string($media['status'] ?? null) ? $media['status'] : null;
		return new self((string)$row['name'], is_int($row['mtu'] ?? null) ? $row['mtu'] : null, is_string($row['mac'] ?? null) ? strtolower($row['mac']) : '',
			$status === null ? $running : $status === 'active', $text,
			array_values(array_filter((array)($row['capabilities'] ?? []), is_string(...))), array_values(array_filter((array)($row['options'] ?? []), is_string(...))));
	}

	/** The capability or option as a flag name set, e.g. ['rxcsum','tso4']. @return list<string> */
	public function reportedFlags(): array {
		return self::flagNames($this->capabilities);
	}

	/** @return list<string> */
	public function enabledFlags(): array {
		return self::flagNames($this->enabled);
	}

	/** @return list<string> */
	private static function flagNames(array $names): array {
		$flags = [];
		foreach ($names as $name) {
			if (isset(self::FLAGS[$name])) {
				$flags[] = self::FLAGS[$name];
			}
		}
		return $flags;
	}

	/** Capability names as AdapterCapabilities knows them (wolmagic, jumbomtu, ...). */
	public function adapterCapabilities(): AdapterCapabilities {
		return new AdapterCapabilities(array_map(static fn(string $flag): string => str_replace('wol_magic', 'wolmagic', $flag), $this->reportedFlags()));
	}
}
