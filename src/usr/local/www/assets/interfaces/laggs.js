/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {render as devices} from './devices.js';

export async function render(ctx) {
	await devices(ctx);
}
