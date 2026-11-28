/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > IPsec > SPDs (pinned status_ipsec_spd.php): the kernel security policies from setkey, with search and paging.
import {badge} from '../shared/ui.js';
import {message} from '../shared/language.js';
import {endpoint} from './ipsec.js';
import {pagedTable} from './ipsec-sad.js';

export async function render(ctx) {
	const data = await ctx.api.request(endpoint + '/spd', {signal: ctx.signal});
	if (ctx.signal.aborted) return;
	pagedTable(ctx, data.rows, ['Mode', 'Source', 'Destination', 'Direction', 'Protocol', 'Tunnel endpoints'],
		row => [row.scope === 'ifnet' ? 'VTI ' + (row.ifname ?? '') : message('Tunnel'), row.srcid, row.dstid,
			badge(row.dir === 'in' ? message('Inbound') : message('Outbound'), row.dir === 'in' ? 'info' : 'neutral'), (row.proto ?? '').toUpperCase(),
			row.src ? row.src + ' → ' + row.dst : ''],
		message('No IPsec security policies.'));
}
