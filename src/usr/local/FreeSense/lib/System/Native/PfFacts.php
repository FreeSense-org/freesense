<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\System\Native;

/* Packet filter facts read from the kernel, replacing pfctl -s text. Read-only. */
interface PfFacts {
	/**
	 * Run state and counters: running, since, debug, hostid, ifname, states, source_nodes, halfopen_states,
	 * syncookies_active, reassemble, checksum (the ruleset checksum as `pfctl -v -s info` prints it: "0x" and 32 lowercase
	 * hex digits), counters, limit_counters, state_table, source_table, traffic.
	 * @return array<string,mixed>
	 */
	public function pfStatus(): array;

	/**
	 * Tables: name, anchor, flags, addresses, rules, anchors, created, matches, misses.
	 * @return list<array<string,mixed>>
	 */
	public function pfTables(): array;

	/**
	 * Addresses of one table: address, prefix, not.
	 * @return list<array<string,mixed>>
	 */
	public function pfTable(string $name): array;

	/**
	 * Up to $limit states (default 5000, at most 50000) and the total count.
	 * @return array{states:list<array<string,mixed>>,total:int,truncated:bool}
	 */
	public function pfStates(?int $limit = null): array;

	/**
	 * Hard limits (`pfctl -vsm`): name (states, src-nodes, frags, table-entries, anchors, eth-anchors), limit.
	 * @return list<array{name:string,limit:int}>
	 */
	public function pfLimits(): array;

	/**
	 * Timeouts (`pfctl -vst`) in pfctl order: name (tcp.first ... interval, adaptive.start, adaptive.end, src.track), value,
	 * unit ("seconds" or "states"), text (as pfctl prints it, "120s" or "60000 states").
	 * @return list<array{name:string,value:int,unit:string,text:string}>
	 */
	public function pfTimeouts(): array;

	/**
	 * Per-interface counters (`pfctl -vvsI`, optionally one name): name, flags (refs, skip, any), cleared (epoch seconds),
	 * references, stats ("4"/"6" => inpass, inblock, outpass, outblock => {packets, bytes}). The "all" row is the sum.
	 * @return list<array<string,mixed>>
	 */
	public function pfInterfaces(?string $name = null): array;

	/**
	 * Rules of the main ruleset (`pfctl -vsr`): scrub rules first. ruleset (scrub|filter), number (as pfctl's @N within its ruleset),
	 * action, direction (in|out|any), quick, log, interface, interface_not, family (inet|inet6|any), protocol, source and destination
	 * ({address, negate, port (text after "port", e.g. "= ssh"), port_low, port_high}), keep_state (keep|modulate|synproxy|none),
	 * label, labels, anchor (anchor name for anchor rules), evaluations, packets, bytes, packets_in/out, bytes_in/out, states,
	 * state_creations, rule_flags, scrub_flags, rule (the definition text as pfctl prints it).
	 * @return list<array<string,mixed>>
	 */
	public function pfRules(): array;

	/**
	 * Labelled rules (`pfctl -s labels`), one row per label: label, evaluations, packets, bytes, packets_in, bytes_in, packets_out,
	 * bytes_out, states, creations.
	 * @return list<array<string,mixed>>
	 */
	public function pfLabels(): array;

	/**
	 * Source tracking nodes (`pfctl -s Sources`): source, destination ("0.0.0.0" when the node has no redirect target), family,
	 * states, connections, rule (rule number), rule_type, node_type, creation (age in seconds), expire (seconds left), packets_in/out,
	 * bytes_in/out, rate ({count (rate times 1000), limit, seconds, last}; pfctl prints count/1000 with one decimal and "/seconds").
	 * @return list<array<string,mixed>>
	 */
	public function pfSources(): array;

	/**
	 * ALTQ queues (`pfctl -sq -v`): interface, name (empty for the interface row), parent, scheduler, bandwidth, interface_bandwidth,
	 * priority, qlimit, flags, qid. Empty when the kernel has no ALTQ.
	 * @return list<array<string,mixed>>
	 */
	public function pfQueues(): array;

	/**
	 * Anchors directly below the main ruleset (`pfctl -s Anchors`): filter anchors first, then Ethernet anchors, each by name.
	 * Empty when the main ruleset calls no anchor.
	 * @return list<string>
	 */
	public function pfAnchors(): array;

	/**
	 * Ethernet rules of the main anchor (`pfctl -v -s ethernet`) in evaluation order: number, action (pass, block, match, anchor),
	 * direction (in, out, any), quick, interface, interface_not, protocol (Ethernet type number, 0 for any), label, labels,
	 * anchor (name for an anchor call), evaluations, packets, bytes. Empty when no Ethernet rule is loaded.
	 * @return list<array<string,mixed>>
	 */
	public function pfEthernet(): array;
}
