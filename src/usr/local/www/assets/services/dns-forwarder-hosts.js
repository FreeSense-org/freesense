/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// DNS Forwarder > Host Overrides (one module per catalogue page; the page itself is in dns-forwarder.js).
import {renderHosts} from './dns-forwarder.js';

export async function render(ctx) {
	await renderHosts(ctx);
}
