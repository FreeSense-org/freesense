/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// DNS Forwarder > Domain Overrides (one module per catalogue page; the page itself is in dns-forwarder.js).
import {renderDomains} from './dns-forwarder.js';

export async function render(ctx) {
	await renderDomains(ctx);
}
