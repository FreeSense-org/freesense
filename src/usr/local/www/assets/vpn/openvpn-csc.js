/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// VPN > OpenVPN > Client Specific Overrides tab (the shared editor is openvpn-editor.js).
import {renderOpenVpnTab} from './openvpn-editor.js';

export async function render(ctx) {
	await renderOpenVpnTab(ctx, 'csc');
}
