<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\System\Native;

/* Routing, neighbour and socket facts from the kernel. Families are 'inet', 'inet6' (and 'unix' for sockets). */
interface NetworkFacts {
	/**
	 * Kernel FIB entries: destination, prefix, gateway, flags (letters), interface, mtu, weight, expire.
	 * @return list<array<string,mixed>>
	 */
	public function routes(string $family, ?int $fib = null): array;

	/**
	 * ARP (inet) or NDP (inet6) cache: ip, mac|null, interface, expires|null, permanent, incomplete, type, plus state/router for inet6.
	 * @return list<array<string,mixed>>
	 */
	public function neighbours(string $family): array;

	/**
	 * Sockets with their owners: user, command, pid, fd, proto, local, foreign, listening (inet/inet6) or local path, connected (unix).
	 * @return list<array<string,mixed>>
	 */
	public function sockets(string $family): array;

	/**
	 * Open BPF descriptors, as netstat -B lists them: pid, interface, flags, received, dropped, matched, slen, hlen, command.
	 * @return list<array<string,mixed>>
	 */
	public function bpf(): array;

	/**
	 * Associated stations of a wireless interface, as ifconfig list sta shows them:
	 * mac, aid, channel, rate, rssi, idle, txseq, rxseq, caps, flags.
	 * @return list<array<string,mixed>>
	 */
	public function wlanStations(string $device): array;
}
