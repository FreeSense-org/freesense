<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Nic;

/** An offload an adapter can inherit from its profile or override. Case order is page order. */
enum OffloadSetting: string {
	case Checksum = 'checksum';
	case Tso = 'tso';
	case Lro = 'lro';
	case Vlan = 'vlan';
	case Wol = 'wol';
	case Ipsec = 'ipsec';

	public function label(): string {
		return match ($this) {
			self::Checksum => 'Checksum offload',
			self::Tso => 'TCP segmentation offload (TSO)',
			self::Lro => 'Large receive offload (LRO)',
			self::Vlan => 'VLAN hardware acceleration',
			self::Wol => 'Wake-on-LAN magic packet',
			self::Ipsec => 'Inline IPsec offload (experimental)',
		};
	}

	/**
	 * Any one of these capabilities makes the setting supported.
	 * @return list<string>
	 */
	public function capabilities(): array {
		return match ($this) {
			self::Checksum => ['txcsum', 'rxcsum', 'txcsum6', 'rxcsum6'],
			self::Tso => ['tso4', 'tso6'],
			self::Lro => ['lro'],
			self::Vlan => ['vlanhwtag'],
			self::Wol => ['wolmagic'],
			self::Ipsec => ['ipsec'],
		};
	}
}
