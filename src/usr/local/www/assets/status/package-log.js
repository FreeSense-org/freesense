/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > System Logs > Packages (pinned status_logs_packages.php): the log of one installed package that declares one. The package
// is `?pkg=`, the filters stay in the URL. The tab strip of the System Logs comes from the shell.
import {message} from '../shared/language.js';
import {table} from '../shared/page-parts.js';
import {badge, button, countLabel, el, emptyState, labeled, toolbar, toolbarFill} from '../shared/ui.js';

const page = '/status/logs/packages';

function rowsFor(data) {
	if (data.raw) return table(['Message'], data.lines.map(line => [line]));
	return table(['Time', 'Process', 'Message'], data.rows.map(row => {
		const text = el('span', row.message);
		const level = row.level === 'error' ? badge('Error', 'block') : row.level === 'warn' ? badge('Warning', 'warn') : null;
		const cell = el('span');
		if (level) cell.append(level, ' ');
		cell.append(text);
		return [row.time, row.process + (row.pid ? '[' + row.pid + ']' : ''), cell];
	}));
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const query = new URLSearchParams();
	for (const name of ['pkg', 'filter', 'message', 'limit']) if (ctx.query.get(name)) query.set(name, ctx.query.get(name));
	const data = await api.request('/api/v1' + page, {signal, query});
	if (signal.aborted) return;
	if (!data.log) {
		target.append(emptyState('No installed package writes a log.'));
		return;
	}
	ctx.setTitle?.(data.log.label);
	const form = el('form');
	const bar = toolbar();
	const choice = labeled(bar, message('Package'), el('select'));
	choice.name = 'pkg';
	for (const item of data.packages) {
		const option = el('option', item.label);
		option.value = item.id;
		option.selected = item.id === data.log.id;
		choice.append(option);
	}
	const field = labeled(bar, message(data.raw ? 'Filter expression' : 'Message'), el('input'));
	field.name = data.raw ? 'filter' : 'message';
	field.type = 'search';
	field.value = ctx.query.get(field.name) ?? '';
	field.autocomplete = 'off';
	const limit = labeled(bar, message('Entries'), el('input'));
	limit.name = 'limit'; limit.type = 'number'; limit.min = 1; limit.max = 2000; limit.value = ctx.query.get('limit') ?? '';
	limit.placeholder = String(data.display.limit);
	const go = () => {
		const next = new URLSearchParams({pkg: choice.value});
		if (field.value) next.set(field.name, field.value);
		if (limit.value) next.set('limit', limit.value);
		return ctx.navigate(page + '?' + next);
	};
	const count = countLabel('entry', 'entries');
	form.append(choice, field, limit);
	bar.append(button(message('Apply filter'), go), toolbarFill(), count, button(message('Refresh'), go));
	choice.addEventListener('change', go, {signal});
	form.addEventListener('keydown', event => { if (event.key === 'Enter' && event.target instanceof HTMLInputElement) { event.preventDefault(); go(); } });
	target.append(form, bar);

	const entries = data.raw ? data.lines : data.rows;
	if (!data.exists) target.append(emptyState('This log has no entries yet.'));
	else if (!entries.length) target.append(emptyState(data.filtered ? 'No log entries match the filter.' : 'No log entries to display.'));
	else target.append(rowsFor(data));
	count.update(entries.length);
	const note = el('p', message('Last {count} entries (maximum {limit}). Filters take regular expressions; start with ! to exclude matches.',
		{count: entries.length, limit: data.limit}));
	note.dataset.logNote = '';
	target.append(note);
}
