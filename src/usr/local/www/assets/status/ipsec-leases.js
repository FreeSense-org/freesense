/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > IPsec > Leases (pinned status_ipsec_leases.php): mobile client address pools with their usage and each lease.
import {table} from '../shared/page-parts.js';
import {badge, banner, countLabel, el, emptyState, labeled, toolbar, toolbarFill} from '../shared/ui.js';
import {message} from '../shared/language.js';
import {endpoint} from './ipsec.js';

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const data = await api.request(endpoint + '/leases', {signal});
	if (signal.aborted) return;
	if (!data.mobile) {
		target.append(emptyState(message('No IPsec pools.'), message('Mobile clients are not enabled.')));
		return;
	}
	if (!data.running) target.append(banner(message('The IPsec daemon is not running.'), null, 'warning'));
	const bar = toolbar();
	const search = labeled(bar, message('Search leases'), el('input'));
	search.type = 'search';
	search.value = new URLSearchParams(location.search).get('q') ?? '';
	const count = countLabel('lease');
	bar.append(toolbarFill(), count);
	const results = el('section');
	target.append(bar, results);
	const display = () => {
		const term = search.value.toLowerCase().trim();
		results.replaceChildren();
		let total = 0;
		for (const pool of data.pools) {
			results.append(table(['Pool', 'Base', 'Online', 'Total usage'], [[pool.name, pool.base, String(pool.online), pool.online + pool.offline + ' / ' + pool.size]]));
			const leases = pool.leases.filter(l => !term || [l.id, l.host].some(v => v.toLowerCase().includes(term)));
			total += leases.length;
			results.append(leases.length ? table(['ID', 'Host', 'Status'],
				leases.map(l => [l.id, l.host, badge(message(l.status === 'online' ? 'Online' : 'Offline'),
				l.status === 'online' ? 'pass' : 'neutral')]), {sortable: [0, 1]})
				: emptyState(message('No leases from this pool yet.')));
		}
		if (!data.pools.length) results.append(emptyState(message('No IPsec pools.')));
		count.update(total);
	};
	search.addEventListener('input', display, {signal});
	display();
}
