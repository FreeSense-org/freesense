/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > NTP tab module (one module per catalogue page); the tab comes from the page id, see ntp.js.
import {render as ntpTab} from './ntp.js';

export async function render(ctx) {
	await ntpTab(ctx);
}
