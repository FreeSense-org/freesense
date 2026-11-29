<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Nat;

/** One loopback port of NAT + Proxy reflection and the server it relays to. */
final readonly class ReflectionProxyListener {
	public function __construct(public int $port, public string $protocol, public string $host, public int $targetPort) {}
}
