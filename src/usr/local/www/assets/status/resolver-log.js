/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > System Logs > DNS Resolver (pinned status_logs.php?logfile=resolver): newest first, with a text filter kept in the URL.
import {message} from '../shared/language.js';
import {table} from '../shared/page-parts.js';
import {button, countLabel, el, emptyState, labeled, toolbar, toolbarFill} from '../shared/ui.js';

const page = '/status/logs/resolver';

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const filter = ctx.query.get('filter') ?? '';
	const state = await api.request('/api/v1' + page, {signal, query: new URLSearchParams(filter ? {filter} : {})});
	if (signal.aborted) return;
	const bar = toolbar();
	const search = labeled(bar, message('Filter'), el('input'));
	search.type = 'search';
	search.value = filter;
	const count = countLabel('entry', 'entries');
	const go = () => ctx.navigate(page + (search.value ? '?' + new URLSearchParams({filter: search.value}) : ''));
	search.addEventListener('keydown', event => { if (event.key === 'Enter') { event.preventDefault(); go(); } });
	bar.append(button(message('Apply filter'), go), toolbarFill(), count, button(message('Refresh'), go));
	target.append(bar);
	const rows = state.rows.map(row => [row.time, row.process + (row.pid ? '[' + row.pid + ']' : ''), row.message]);
	target.append(rows.length ? table([message('Time'), message('Process'), message('Message')], rows)
		: emptyState(state.available ? message('No log entries.') : message('This log has no entries yet.')));
	count.update(rows.length);
}
