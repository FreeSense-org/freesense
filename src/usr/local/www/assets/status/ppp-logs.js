/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > System Logs > PPPoE/L2TP Server (pinned status_logs_vpn.php): PPPoE Logins, PPPoE Service, L2TP Logins and L2TP Service,
// newest first, with a text filter. The view and filter stay in the URL (?view=, ?filter=). Controls come from shared/ui.js.
import {message} from '../shared/language.js';
import {table} from '../shared/page-parts.js';
import {button, countLabel, el, emptyState, labeled, pillTabs, tab, toolbar, toolbarFill} from '../shared/ui.js';

const page = '/status/logs/vpn';
const VIEWS = {'pppoe-logins': 'PPPoE Logins', 'pppoe-service': 'PPPoE Service', 'l2tp-logins': 'L2TP Logins', 'l2tp-service': 'L2TP Service'};

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const view = VIEWS[ctx.query.get('view')] ? ctx.query.get('view') : 'pppoe-logins';
	const filter = ctx.query.get('filter') ?? '';
	const query = new URLSearchParams({view});
	if (filter) query.set('filter', filter);
	const state = await api.request('/api/v1' + page, {signal, query});
	if (signal.aborted) return;
	const strip = pillTabs(message('PPPoE/L2TP log'));
	for (const [key, title] of Object.entries(VIEWS)) {
		const link = tab(message(title), page + '?view=' + key);
		link.dataset.page = '';
		if (key === view) link.setAttribute('aria-current', 'page');
		strip.append(link);
	}
	const bar = toolbar();
	const search = labeled(bar, message('Filter'), el('input'));
	search.type = 'search';
	search.value = filter;
	const count = countLabel('entry', 'entries');
	const go = () => ctx.navigate(page + '?' + new URLSearchParams({view, ...(search.value ? {filter: search.value} : {})}));
	search.addEventListener('keydown', event => { if (event.key === 'Enter') { event.preventDefault(); go(); } });
	bar.append(button(message('Apply filter'), go), toolbarFill(), count, button(message('Refresh'), go));
	target.append(strip, bar);
	const logins = view.endsWith('-logins');
	const rows = state.rows.map(row => logins ? [row.time, row.action === 'login' ? message('Login') : message('Logout'), row.user, row.ip]
		: [row.time, row.process + (row.pid ? '[' + row.pid + ']' : ''), row.message]);
	target.append(rows.length ? table(logins ? [message('Time'), message('Action'), message('User'), message('IP address')]
		: [message('Time'), message('Process'), message('Message')], rows)
		: emptyState(state.available ? message('No log entries.') : message('This log has no entries yet.')));
	count.update(rows.length);
}
