<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

/**
 * Live facts the swanctl writer needs from the appliance: interface addresses and subnets, name resolution and CARP state.
 * The native implementation reads the running system; tests pass fixed answers. Interface names are the configured names
 * (`wan`, `lan`, `opt1`, a `_vip` reference or a gateway group), as stored in phase 1 and phase 2 entries.
 */
interface IpsecHost {
	/** The interface's primary address of the family (`inet` or `inet6`), or '' when it has none. */
	public function address(string $interface, string $family): string;

	/** The interface's attached network as `network/bits`, or '' when it has none. */
	public function subnet(string $interface, string $family): string;

	/** An address of the family for a host name, or '' when it does not resolve (`both` accepts either family). */
	public function resolve(string $host, string $family): string;

	/** Whether the interface (a CARP VIP or a gateway group on one) is a CARP backup, so tunnels must not initiate. */
	public function carpBackup(string $interface): bool;

	/** The real device of an interface name (`wan` -> `vtnet0`), or '' when unknown; used for interfaces_use. */
	public function device(string $interface): string;

	/** @return list<string> the configured interface names (for the keep-alive ping source lookup) */
	public function interfaces(): array;
}
