/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > System Logs for every log of the catalogue (pinned status_logs.php): the log is `?log=`, the toolbar filters stay in the URL.
// The tab strips (System, Authentication ...) come from the shell; this page draws the filter toolbar, the entries, "Log settings"
// (the per-log overrides) and "Clear log".
import {message} from '../shared/language.js';
import {table} from '../shared/page-parts.js';
import {registerForm} from '../shared/commands.js';
import {editorDialog, settingsForm, withHelp} from '../shared/settings-form.js';
import {badge, button, countLabel, el, emptyState, errorOutput, labeled, pageActions, style, toolbar, toolbarFill} from '../shared/ui.js';

const page = '/status/logs/system';
const FILTERS = ['filter', 'time', 'process', 'pid', 'message', 'limit'];
const HELP = {
	cronorder: 'Newest first or oldest first for this log. Default uses the general log display setting.',
	format: 'Raw shows each line as the service wrote it. Default uses the general log display setting.',
	nentries: 'Entries shown for this log. Leave empty to use the general number.',
	logfilesize: 'Rotate the log at this size. Leave empty to use the general size. Sizes are checked once a minute.',
	rotatecount: 'Rotated files kept before the oldest is removed. Leave empty to use the general count.',
	lognginx: 'Errors from the web server of the GUI and Captive Portal appear in this log.',
};

/** The fields of the filter toolbar of a log, as [query name, label, width]. */
function filterFields(data) {
	if (data.log.formats.length === 1 && data.log.formats[0] === 'parsed' && !data.raw && data.rows[0]?.login !== undefined || data.log.id === 'user-events') {
		return {quick: [['message', 'User'], ['process', 'Duration', 'narrow']], more: [['time', 'Login time'], ['pid', 'TTY']]};
	}
	if (data.raw) return {quick: [['filter', 'Filter expression']], more: []};
	return {quick: [['message', 'Message'], ['process', 'Process', 'narrow']], more: [['time', 'Time'], ['pid', 'PID']]};
}

function tableFor(data) {
	if (data.log.id === 'user-events') {
		return table(['Login Time', 'Duration', 'TTY', 'User/Message'], data.rows.map(row => [row.login, row.duration, row.tty,
			row.host ? row.user + ' ' + row.host : row.user]));
	}
	if (data.raw) return table(['Message'], data.lines.map(line => [line]));
	const rows = data.rows.map(row => {
		const text = el('span', row.message);
		const level = row.level === 'error' ? badge('Error', 'block') : row.level === 'warn' ? badge('Warning', 'warn') : null;
		return [row.time, row.process + (row.pid ? '[' + row.pid + ']' : ''), level ? [level, ' ', text] : text];
	}).map(cells => cells.map(cell => Array.isArray(cell) ? cell.reduce((box, part) => { box.append(part); return box; }, el('span')) : cell));
	return table(['Time', 'Process', 'Message'], rows);
}

function clearAction(ctx, data, registry) {
	const descriptor = registry.operations.clearLog;
	if (!descriptor || !data.log.clearable) return;
	const form = el('form');
	const submit = el('button', message('Clear log'));
	submit.type = 'submit';
	style(submit, 'button.danger', 'button.small');
	form.append(submit, errorOutput());
	pageActions(ctx.signal, form);
	registerForm(form, {descriptor, signal: ctx.signal, computed: {log: () => data.log.id},
		confirmation: () => message('Clear the {name} log? Every entry in this log file is removed. This cannot be undone.', {name: message(data.log.label)}),
		async execute(body) {
			await ctx.api.request(descriptor.path, {method: descriptor.method, command: 'clearLog', body, signal: ctx.signal});
			if (!ctx.signal.aborted) await ctx.reload('The log was cleared.');
		}});
}

function settingsAction(ctx, data, registry) {
	const descriptor = registry.operations.saveLogSettings;
	if (!descriptor) return;
	const open = button(message('Log settings'), () => {
		const s = data.settings;
		const hidden = {log: () => data.log.id};
		if (!s.rotates) { hidden.logfilesize = () => undefined; hidden.rotatecount = () => undefined; }
		if (!s.nginx) hidden.lognginx = () => undefined;
		const sections = [{title: 'Display', fields: ['cronorder', 'format', 'nentries']}];
		if (s.rotates) sections.push({title: 'Rotation', fields: ['logfilesize', 'rotatecount']});
		if (s.nginx) sections.push({title: 'Sources', fields: ['lognginx']});
		const dialog = editorDialog({host: ctx.target, signal: ctx.signal}, body => settingsForm(body, {operation: 'saveLogSettings',
			descriptor: withHelp(descriptor, HELP), hidden, sections, title: message('{name} log settings', {name: message(data.log.label)}),
			submit: 'Save', api: ctx.api, signal: ctx.signal,
			values: {revision: s.revision, cronorder: s.cronorder, format: s.format, nentries: s.nentries ?? undefined,
				logfilesize: s.logfilesize ?? undefined, rotatecount: s.rotatecount ?? undefined, lognginx: s.lognginx},
			saved: async () => { dialog.close(); await ctx.reload('Log settings saved.'); }}));
	});
	pageActions(ctx.signal, open);
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	if (!ctx.query.has('log')) {
		// One address per view, so the tab strip knows which tab is current.
		history.replaceState(null, '', page + '?log=system');
		return ctx.reload();
	}
	const log = ctx.query.get('log');
	const query = new URLSearchParams({log});
	for (const name of FILTERS) if (ctx.query.get(name)) query.set(name, ctx.query.get(name));
	const [data, registry] = await Promise.all([api.request('/api/v1' + page, {signal, query}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	ctx.setTitle?.(data.log.label);
	settingsAction(ctx, data, registry);
	clearAction(ctx, data, registry);

	const fields = filterFields(data);
	const go = () => {
		const next = new URLSearchParams({log});
		for (const [name] of [...fields.quick, ...fields.more, ['limit']]) {
			const input = form.elements[name];
			if (input?.value) next.set(name, input.value);
		}
		return ctx.navigate(page + '?' + next);
	};
	const form = el('form');
	const bar = toolbar();
	const input = (name, label, kind) => {
		const field = labeled(bar, message(label), el('input'));
		field.name = name;
		field.type = 'search';
		field.value = ctx.query.get(name) ?? '';
		field.autocomplete = 'off';
		if (kind === 'narrow') field.size = 10;
		form.append(field);
		return field;
	};
	for (const [name, label, kind] of fields.quick) input(name, label, kind);
	const count = countLabel('entry', 'entries');
	const apply = button(message('Apply filter'), go);
	const refresh = button(message('Refresh'), go);
	bar.append(apply);
	let more = null;
	if (fields.more.length) {
		more = el('details');
		more.dataset.logFilters = '';
		more.open = fields.more.some(([name]) => ctx.query.get(name)) || ctx.query.get('limit') !== null;
		more.append(el('summary', message('More filters')));
		const extra = toolbar();
		const add = (name, label, type = 'search') => {
			const field = labeled(extra, message(label), el('input'));
			field.name = name; field.type = type; field.value = ctx.query.get(name) ?? ''; field.autocomplete = 'off';
			if (type === 'number') { field.min = 1; field.max = 2000; field.placeholder = String(data.display.limit); }
			form.append(field);
		};
		for (const [name, label] of fields.more) add(name, label);
		add('limit', 'Entries', 'number');
		more.append(extra);
	} else {
		const extra = labeled(bar, message('Entries'), el('input'));
		extra.name = 'limit'; extra.type = 'number'; extra.min = 1; extra.max = 2000; extra.value = ctx.query.get('limit') ?? ''; extra.placeholder = String(data.display.limit);
		form.append(extra);
	}
	const reset = data.filtered || ctx.query.get('limit') ? button(message('Reset'), () => ctx.navigate(page + '?log=' + log), '') : null;
	bar.append(...(reset ? [reset] : []), toolbarFill(), count, refresh);
	form.addEventListener('keydown', event => { if (event.key === 'Enter' && event.target instanceof HTMLInputElement) { event.preventDefault(); go(); } });
	target.append(form, bar);
	if (more) target.append(more);

	const entries = data.raw ? data.lines : data.rows;
	if (!data.exists) target.append(emptyState('This log has no entries yet.'));
	else if (!entries.length) target.append(emptyState(data.filtered ? 'No log entries match the filter.' : 'No log entries to display.'));
	else target.append(tableFor(data));
	count.update(entries.length);
	const note = el('p', message('Last {count} entries (maximum {limit}). Filters take regular expressions; start with ! to exclude matches.',
		{count: entries.length, limit: data.limit}));
	note.dataset.logNote = '';
	target.append(note);
}
