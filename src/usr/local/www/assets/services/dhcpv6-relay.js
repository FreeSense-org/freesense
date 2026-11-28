/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > DHCPv6 Relay (pinned services_dhcpv6_relay.php): the DHCP Relay page for the IPv6 family.
import {relayPage} from './dhcp-relay.js';

export async function render(ctx) {
	await relayPage(ctx, 6);
}
