<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

/**
 * The compiled policy without the automatic host rules of Firewall\Automatic\HostDefaults (link-local and port 0 blocks, the firewall's
 * own outbound passes). Tests that compare the compiler against PolicyPreview or a hand-built journal input use it to keep
 * their assertion about the rest of the policy.
 */
function withoutHostDefaults(string $text): string {
	return preg_replace('/^.*label "fs:(?:linklocal4|port0|bogons|antispoof|staticroutes|icmp6|dhcpv6|self-out|self-route)"\n/m', '', $text);
}
