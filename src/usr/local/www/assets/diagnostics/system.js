/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {style, errorOutput, tabs as tabNav} from '../shared/ui.js';
import {registerForm, runRegisteredForm, showErrors} from '../shared/commands.js';
import {diagnosticPage, node, sortableHeaders, tableFrame} from '../shared/diagnostic-filters.js';
import {ipv6Bytes} from '../shared/formats.js';
import {message as translated, formatNumber, formatTime} from '../shared/language.js';

const SIZES = [['T', 1099511627776], ['G', 1073741824], ['M', 1048576], ['K', 1024]];
const numeric = new Intl.Collator(undefined, {numeric: true});

function whenStyled(signal) {
	if (document.querySelector('link[data-system-diagnostics]')) return Promise.resolve();
	return new Promise(resolve => {
		const link = node('link');
		link.rel = 'stylesheet';
		link.href = '/assets/diagnostics/system.css';
		link.dataset.systemDiagnostics = '';
		link.addEventListener('load', resolve, {once: true});
		link.addEventListener('error', resolve, {once: true});
		signal.addEventListener('abort', resolve, {once: true});
		document.head.append(link);
	});
}

function size(bytes) {
	for (const [unit, factor] of SIZES) {
		if (bytes >= factor) return (bytes / factor).toFixed(bytes >= 10 * factor ? 0 : 1) + unit;
	}
	return bytes + 'B';
}

function field(form, name, label, control, hint) {
	const box = node('div');
	box.dataset.field = '';
	const title = node('label', label);
	const id = 'system-' + name;
	title.htmlFor = id;
	control.id = id;
	const error = errorOutput(name);
	error.id = id + '-error';
	style(error, 'error');
	control.setAttribute('aria-describedby', error.id);
	box.append(title, control, error);
	if (hint) box.append(node('small', hint, 'quiet'));
	form.append(box);
	return control;
}

async function copy(text, button) {
	const label = button.textContent;
	try {
		await navigator.clipboard.writeText(text);
		button.textContent = translated('Copied');
	} catch {
		button.textContent = translated('Copy failed');
	}
	setTimeout(() => { button.textContent = label; }, 1500);
}

function copyButton(textOf) {
	const button = node('button', 'Copy', 'secondary');
	button.type = 'button';
	button.addEventListener('click', () => void copy(textOf(), button));
	return button;
}

// ---- Diagnostics > System Activity -----------------------------------------------------------------------

const THREAD_COLUMNS = [['pid', 'PID'], ['user', 'User'], ['priority', 'Priority'], ['nice', 'Nice'], ['size', 'Size'], ['resident', 'Resident'],
	['state', 'State'], ['time', 'CPU time'], ['cpu', 'CPU %'], ['command', 'Command']];
const NUMERIC_COLUMNS = new Set(['pid', 'priority', 'size', 'resident', 'time', 'cpu']);

function clock(text) {
	return text.split(':').reduce((total, part) => total * 60 + (Number.parseFloat(part) || 0), 0);
}

function sortValue(row, key) {
	if (key === 'size') return row.sizeBytes ?? 0;
	if (key === 'resident') return row.residentBytes ?? 0;
	if (key === 'time') return clock(row.time);
	return row[key];
}

function compareThreads(key, a, b) {
	const x = sortValue(a, key), y = sortValue(b, key);
	return typeof x === 'number' && typeof y === 'number' ? x - y : numeric.compare(String(x), String(y));
}

export async function systemActivityPage(content, api, signal, table, facts) {
	await whenStyled(signal);
	if (signal.aborted) return;
	const options = {key: 'systemActivity', page: '/diagnostics/system-activity', legend: 'Filter threads', loading: 'Gathering system activity…',
		labels: {filter: 'Search command, user, state…', busy: 'Threads', limit: 'Row limit'},
		choiceLabels: {busy: {all: 'All threads', yes: 'Using CPU', no: 'Idle'}}, rowLimits: {count: 'limit', all: 'allRows'}, followInterval: 2500};
	const sort = {key: null, direction: 1};
	const raw = node('details', undefined, 'system-raw');
	const rawText = node('pre', 'Gathering CPU activity, please wait…', 'system-output');
	raw.append(node('summary', 'Raw output of top'), node('div', undefined, 'system-bar'), rawText);
	raw.querySelector('.system-bar').append(copyButton(() => rawText.textContent));
	await diagnosticPage(content, api, signal, options, (result, devices, summary, results, progress) => {
		const s = result.summary, memory = s.memory;
		const total = ['active', 'inact', 'laundry', 'wired', 'free'].reduce((sum, key) => sum + (memory[key] ?? 0), 0);
		summary.replaceChildren(facts([['Load average', s.load.map(value => value.toFixed(2)).join('  ')],
			['CPU in use', s.cpuIdle === null ? 'Unknown' : (100 - s.cpuIdle).toFixed(1) + ' %'],
			['Free memory', memory.free === undefined ? 'Unknown' : size(memory.free) + ' of ' + size(total)], ['Threads', s.threads ?? result.total]]));
		const detail = [s.cpuDetail, s.states && 'Threads: ' + s.states].filter(Boolean).join(' · ');
		if (detail) summary.append(node('p', detail, 'quiet system-detail'));
		results.replaceChildren();
		if (!result.rows.length) results.append(node('p', 'No matching threads.'));
		else {
			const block = table(THREAD_COLUMNS.map(([, label]) => label), []);
			const body = block.querySelector('tbody');
			const redraw = () => {
				const rows = sort.key ? result.rows.toSorted((a, b) => compareThreads(sort.key, a, b) * sort.direction) : result.rows;
				const fragment = document.createDocumentFragment();
				for (const row of rows) {
					const line = node('tr');
					for (const [key] of THREAD_COLUMNS) {
						const cell = line.insertCell();
						cell.textContent = key === 'cpu' ? row.cpu.toFixed(2) + '%' : String(row[key]);
						if (NUMERIC_COLUMNS.has(key)) cell.className = 'system-num';
						if (key === 'command') cell.className = 'system-command';
					}
					fragment.append(line);
				}
				body.replaceChildren(fragment);
			};
			sortableHeaders(block, THREAD_COLUMNS, sort, redraw);
			redraw();
			results.append(block);
		}
		results.append(node('p', 'Every thread of every process, busiest first. CPU % is the weighted CPU share of the thread; kernel threads are shown in braces.', 'quiet'));
		rawText.textContent = result.raw;
		progress.textContent = (result.truncated ? 'Showing ' + result.rows.length + ' of ' + result.matched + ' matching threads. ' : '') +
			'Updated ' + formatTime() + '.';
	});
	if (!signal.aborted) content.append(raw);
}

// ---- Diagnostics > S.M.A.R.T. Status ----------------------------------------------------------------------

const VIEWS = {info: 'Information', logs: 'Logs', test: 'Self-tests'};
const MARKS = /(PASSED|FAILED|Warning)/;
const MARK_CLASS = {PASSED: 'system-pass', FAILED: 'system-fail', Warning: 'system-warn'};
const HEALTH = {passed: 'Passed', failed: 'Failing', unknown: 'Unknown'};

function marked(text) {
	const out = node('pre', undefined, 'system-output');
	out.id = 'smart-output';
	for (const part of text.split(MARKS)) {
		if (Object.hasOwn(MARK_CLASS, part)) out.append(node('span', part, MARK_CLASS[part]));
		else out.append(part);
	}
	return out;
}

export async function smartPage(content, api, signal, facts) {
	await whenStyled(signal);
	const registry = await api.request('/api/v1/forms', {signal});
	if (signal.aborted) return;
	const descriptor = registry.reads?.smart;
	if (!descriptor) throw new Error('The S.M.A.R.T. reader is unavailable.');
	const writes = {start: registry.operations?.startSmartTest, abort: registry.operations?.abortSmartTests};
	const overview = await api.request(descriptor.path, {signal, query: new URLSearchParams()});
	if (signal.aborted) return;
	if (!overview.installed) {
		content.append(node('p', 'S.M.A.R.T. is unavailable on this appliance because smartmontools is not installed. ' +
			(overview.drives.length ? 'Drives found: ' + overview.drives.join(', ') + '.' : 'No drives were found.'), 'system-empty'));
		return;
	}
	if (!overview.drives.length) {
		content.append(node('p', 'No drives were found.', 'system-empty'));
		return;
	}
	const initial = new URLSearchParams(location.search);
	let view = Object.hasOwn(VIEWS, initial.get('view')) ? initial.get('view') : 'info';
	const tabs = tabNav('');
	tabs.classList.add('system-tabs');
	tabs.setAttribute('aria-label', translated('S.M.A.R.T. views'));
	const panel = node('section'), output = node('section');
	output.setAttribute('aria-live', 'polite');
	content.append(tabs, panel, output);
	let drive = overview.drives.includes(initial.get('device')) ? initial.get('device') : overview.drives[0];

	function empty() {
		output.replaceChildren(node('p', 'Pick a drive to read its S.M.A.R.T. health, attributes and logs, or to run a self-test.', 'system-empty'));
	}

	function show(result, summary) {
		const head = node('div', undefined, 'system-result-head');
		head.append(node('h2', result.title), copyButton(() => result.output));
		output.replaceChildren(head);
		if (summary) {
			const rows = [['Health', HEALTH[summary.health]], ['Model', summary.info.model ?? 'Unknown']];
			if (summary.temperature !== null) rows.push(['Temperature', summary.temperature + ' °C']);
			if (summary.powerOnHours !== null) rows.push(['Power-on hours', formatNumber(summary.powerOnHours)]);
			output.append(facts(rows));
			if (summary.support === 'unavailable') output.append(node('p', 'This drive does not report S.M.A.R.T. data (typical for virtual disks).', 'quiet'));
		}
		if (result.flags.length) {
			const list = node('ul', undefined, 'system-flags');
			list.setAttribute('aria-label', 'smartctl exit status');
			for (const flag of result.flags) list.append(node('li', flag));
			output.append(list);
		}
		output.append(marked(result.output));
	}

	function drives(form) {
		const select = node('select');
		for (const name of overview.drives) select.add(new Option('/dev/' + name, name));
		select.value = drive;
		select.name = 'device';
		select.addEventListener('change', () => { drive = select.value; });
		return field(form, 'device', 'Drive', select);
	}

	function readForm() {
		const form = node('form', undefined, 'system-pick');
		form.dataset.systemRead = view;
		form.setAttribute('aria-label', VIEWS[view]);
		const hidden = node('input');
		hidden.type = 'hidden'; hidden.name = 'view'; hidden.value = view;
		const fields = node('fieldset');
		fields.dataset.formPanel = '';
		fields.disabled = true; fields.dataset.unlock = '';
		form.append(fields);
		drives(fields);
		const type = node('select');
		for (const [key, label] of Object.entries(overview.views[view])) type.add(new Option(label, key));
		if (initial.has('type') && Object.hasOwn(overview.views[view], initial.get('type')) && initial.get('view') === view) type.value = initial.get('type');
		type.name = 'type';
		field(fields, 'type', view === 'info' ? 'Information type' : 'Log', type);
		const submit = node('button', 'View');
		submit.type = 'submit';
		submit.disabled = true;
		fields.append(submit, hidden);
		const error = errorOutput();
		style(error, 'error');
		form.append(error);
		registerForm(form, {descriptor, signal, async execute(values) {
			const query = new URLSearchParams(values);
			const data = await api.request(descriptor.path, {query, signal});
			if (signal.aborted) return;
			show(data.result, data.result.summary);
			history.pushState(null, '', '/diagnostics/smart?' + query);
		}});
		return form;
	}

	function testForms() {
		const wrapper = node('div');
		if (!writes.start) {
			wrapper.append(node('p', 'Your key can view but not change these settings, so self-tests cannot be started.', 'system-empty'));
			return wrapper;
		}
		const form = node('form', undefined, 'system-pick');
		form.dataset.systemRead = 'test';
		form.setAttribute('aria-label', translated('Start a self-test'));
		const fields = node('fieldset');
		fields.dataset.formPanel = '';
		fields.disabled = true; fields.dataset.unlock = '';
		form.append(fields);
		drives(fields);
		const type = node('select');
		for (const [key, label] of Object.entries(overview.views.tests)) type.add(new Option(label, key));
		type.name = 'type';
		field(fields, 'type', 'Test type', type, 'Conveyance tests are for ATA disks only. Tests run in the background on the drive; check the self-test log for the result.');
		const submit = node('button', 'Start test');
		submit.type = 'submit'; submit.disabled = true;
		fields.append(submit);
		const error = errorOutput();
		style(error, 'error');
		form.append(error);
		registerForm(form, {descriptor: writes.start, signal, async execute(values) {
			const result = await api.request(writes.start.path, {method: writes.start.method, command: 'startSmartTest', body: values, signal});
			if (!signal.aborted) show(result, null);
		}});
		wrapper.append(form);
		if (writes.abort) {
			const stop = node('form', undefined, 'system-actions');
			stop.setAttribute('aria-label', translated('Abort self-tests'));
			const device = node('input');
			device.type = 'hidden'; device.name = 'device'; device.value = drive;
			const button = node('button', 'Abort tests', 'secondary system-danger');
			button.type = 'submit'; button.disabled = true;
			const failure = errorOutput();
			style(failure, 'error');
			stop.append(device, button, failure);
			fields.querySelector('select[name=device]').addEventListener('change', event => { device.value = event.target.value; });
			registerForm(stop, {descriptor: writes.abort, signal, async execute(values) {
				const result = await api.request(writes.abort.path, {method: writes.abort.method, command: 'abortSmartTests', body: values, signal});
				if (!signal.aborted) show(result, null);
			}});
			wrapper.append(stop);
		}
		return wrapper;
	}

	function render() {
		tabs.replaceChildren();
		for (const [key, label] of Object.entries(VIEWS)) {
			const link = node('a', label);
			link.href = '/diagnostics/smart?view=' + key;
			if (key === view) link.setAttribute('aria-current', 'page');
			link.addEventListener('click', event => {
				event.preventDefault();
				if (key === view) return;
				view = key;
				initial.delete('type');
				history.pushState(null, '', link.pathname + link.search);
				render();
				empty();
			}, {signal});
			tabs.append(link);
		}
		panel.replaceChildren(view === 'test' ? testForms() : readForm());
	}

	render();
	empty();
	if (initial.has('device') && view !== 'test' && overview.drives.includes(initial.get('device'))) {
		const form = panel.querySelector('form');
		runRegisteredForm(form);
	}
}

// ---- Diagnostics > Tables ---------------------------------------------------------------------------------

function addressKey(value) {
	const [host, prefix] = value.split('/');
	const bytes = host.includes(':') ? ipv6Bytes(host) : host.split('.').map(Number);
	return bytes ? [bytes.length, ...bytes, Number(prefix ?? bytes.length * 8)] : null;
}

function compareAddress(column, a, b) {
	if (column !== 'address') return numeric.compare(a.kind, b.kind);
	const first = addressKey(a.address), second = addressKey(b.address);
	if (!first || !second) return numeric.compare(a.address, b.address);
	for (const [index, byte] of first.entries()) if (byte !== second[index]) return byte - (second[index] ?? 0);
	return 0;
}

export async function tablesPage(content, api, signal, facts) {
	await whenStyled(signal);
	const registry = await api.request('/api/v1/forms', {signal});
	if (signal.aborted) return;
	const descriptor = registry.reads?.tables;
	if (!descriptor) throw new Error('The firewall tables are unavailable.');
	const changes = {remove: registry.operations?.removeTableEntry, empty: registry.operations?.emptyTable, refresh: registry.operations?.refreshTable};
	const initial = new URLSearchParams(location.search);
	const summary = node('div'), status = node('p'), results = node('section');
	status.setAttribute('role', 'status');
	const form = node('form', undefined, 'system-filters');
	form.dataset.diagnosticFilters = 'tables';
	form.setAttribute('aria-label', translated('Filter table entries'));
	const fields = node('fieldset');
	fields.disabled = true; fields.dataset.unlock = '';
	form.append(fields);
	const picker = node('select');
	picker.name = 'table';
	field(fields, 'table', 'Table', picker);
	const search = node('input');
	search.name = 'filter';
	search.type = 'search';
	search.value = initial.get('filter') ?? '';
	field(fields, 'filter', 'Search entries…', search);
	const limit = node('select');
	limit.dataset.computed = 'limit';
	for (const count of descriptor.rowLimits.presets) limit.add(new Option(translated('{count} rows', {count}), count));
	limit.add(new Option('All rows (up to ' + formatNumber(descriptor.rowLimits.allLimit) + ')', 'all'));
	const wanted = initial.get('allRows') === 'true' ? 'all' : initial.get('limit') ?? String(descriptor.fields.limit.default);
	if (![...limit.options].some(option => option.value === wanted)) limit.add(new Option(wanted, wanted));
	limit.value = wanted;
	field(fields, 'limit', 'Row limit', limit);
	const apply = node('button', 'Filter');
	apply.type = 'submit'; apply.disabled = true;
	fields.append(apply);
	const formError = errorOutput();
	style(formError, 'error');
	form.append(formError);
	content.append(summary, form, status, results);
	const sort = {key: null, direction: 1};
	let current = null;
	let query = initial;

	const removal = changes.remove && node('form');
	let entryInput, tableInput;
	if (removal) {
		removal.setAttribute('aria-label', translated('Remove table entries'));
		tableInput = node('input'); entryInput = node('input');
		tableInput.type = entryInput.type = 'hidden';
		tableInput.name = 'table'; entryInput.name = 'entry';
		const submit = node('button', 'Remove');
		submit.type = 'submit'; submit.className = 'visually-hidden';
		removal.append(tableInput, entryInput, submit, errorOutput('table'), errorOutput('entry'), errorOutput());
	}

	async function load(next, push) {
		const data = await api.request(descriptor.path, {query: next, signal});
		if (signal.aborted) return;
		query = next;
		current = data;
		picker.replaceChildren(...data.tables.map(item => new Option(item.label, item.name)));
		if (data.table) picker.value = data.table.name;
		const table = data.table;
		summary.replaceChildren(facts([['Entries', table ? formatNumber(table.total) : '0'],
			['Table type', table ? (table.kind === 'alias' ? 'Address alias' : 'System') : 'None']]));
		render();
		if (push) history.pushState(null, '', '/diagnostics/tables' + (next.size ? '?' + next : ''));
	}

	function render() {
		const table = current.table;
		results.replaceChildren();
		for (const old of removal?.querySelectorAll('[data-table-wrap]') ?? []) old.remove();
		status.textContent = '';
		if (!table) {
			results.append(node('p', 'No firewall tables are loaded.', 'system-empty'));
			return;
		}
		const changeable = !table.constant;
		if (!changeable) results.append(node('p', 'This table belongs to the confirmed firewall policy, so it is read-only.', 'quiet'));
		// The pinned "Update now" of the bogon and URL tables: download the list again and load it.
		if (table.refresh && changes.refresh) {
			const update = node('form', undefined, 'system-actions');
			update.setAttribute('aria-label', translated('Update table'));
			const name = node('input');
			name.type = 'hidden'; name.name = 'table'; name.value = table.name;
			const button = node('button', 'Update now', 'secondary');
			button.type = 'submit'; button.disabled = true;
			const failure = errorOutput();
			style(failure, 'error');
			update.append(name, button, failure);
			registerForm(update, {descriptor: changes.refresh, signal, async execute(values) {
				const receipt = await api.request(changes.refresh.path, {method: changes.refresh.method, command: 'refreshTable', body: values, signal});
				if (!signal.aborted) { await load(query, false); status.textContent = translated(receipt.message); }
			}});
			results.append(update);
		}
		if (changeable && changes.empty && table.total > 0) {
			const wipe = node('form', undefined, 'system-actions');
			wipe.setAttribute('aria-label', translated('Empty table'));
			const name = node('input');
			name.type = 'hidden'; name.name = 'table'; name.value = table.name;
			const button = node('button', 'Empty table', 'secondary system-danger');
			button.type = 'submit'; button.disabled = true;
			const failure = errorOutput();
			style(failure, 'error');
			wipe.append(name, button, failure);
			registerForm(wipe, {descriptor: changes.empty, signal, confirmation: () => 'Remove all entries from “' + table.label + '”?',
				async execute(values) {
					await api.request(changes.empty.path, {method: changes.empty.method, command: 'emptyTable', body: values, signal});
					if (!signal.aborted) { await load(query, false); status.textContent = translated('The table was emptied.'); }
				}});
			results.append(wipe);
		}
		if (!table.rows.length) {
			results.append(node('p', table.total ? 'No matching entries.' : 'No entries exist in this table.'));
		} else {
			const columns = [['address', 'Address'], ['kind', 'Kind']];
			const showActions = changeable && removal;
			const block = node('table');
			const head = block.createTHead().insertRow();
			for (const [, label] of columns) head.append(Object.assign(node('th', label), {scope: 'col'}));
			if (showActions) head.append(Object.assign(node('th', 'Actions'), {scope: 'col'}));
			block.createTBody();
			const body = block.tBodies[0];
			const redraw = () => {
				const rows = sort.key ? table.rows.toSorted((a, b) => compareAddress(sort.key, a, b) * sort.direction) : table.rows;
				const fragment = document.createDocumentFragment();
				for (const row of rows) {
					const line = node('tr');
					line.insertCell().append(node('span', row.address, 'system-mono'));
					line.insertCell().append(row.kind === 'network' ? 'Network' : 'Host');
					if (showActions) {
						const remove = node('button', 'Remove', 'secondary system-remove');
						remove.type = 'button';
						remove.setAttribute('aria-label', translated('Remove ') + row.address);
						remove.addEventListener('click', () => {
							tableInput.value = table.name;
							entryInput.value = row.address;
							void runRegisteredForm(removal);
						});
						line.insertCell().append(remove);
					}
					fragment.append(line);
				}
				body.replaceChildren(fragment);
			};
			sortableHeaders(block, columns, sort, redraw);
			redraw();
			const wrap = tableFrame();
			wrap.append(block);
			if (showActions) {
				showErrors(removal);
				removal.append(wrap);
				results.append(removal);
			} else results.append(wrap);
		}
		const notes = [];
		if (table.truncated) notes.push('Showing ' + table.rows.length + ' of ' + formatNumber(table.matched) + ' matching entries.');
		if (current.ignored) notes.push(translated(current.ignored === 1 ? '{count} other firewall table is not shown here.' : '{count} other firewall tables are not shown here.', {count: current.ignored}));
		status.textContent = notes.join(' ');
		results.append(
			node(
			'p',
			'Aliases become tables when they are loaded into the active firewall ruleset. This page shows the addresses the firewall is using right now.',
			'quiet'));
	}

	if (removal) {
		registerForm(removal, {descriptor: changes.remove, signal,
			confirmation: values => 'Remove “' + values.entry + '” from “' + (current.tables.find(item => item.name === values.table)?.label ?? values.table) + '”?',
			async execute(values) {
				await api.request(changes.remove.path, {method: changes.remove.method, command: 'removeTableEntry', body: values, signal});
				if (!signal.aborted) { await load(query, false); status.textContent = translated('The address was removed.'); }
			}});
	}
	const included = {table: () => picker.value !== '', filter: () => search.value !== ''};
	const computed = {limit: () => limit.value === 'all' ? undefined : (/^(0|[1-9][0-9]*)$/.test(limit.value) ? Number(limit.value) : NaN), allRows: () => limit.value === 'all'};
	registerForm(form, {descriptor, signal, included, computed, async execute(values) {
		const next = new URLSearchParams();
		for (const [name, value] of Object.entries(values)) {
			if (value !== descriptor.fields[name].default) next.set(name, String(value));
		}
		await load(next, true);
	}});
	// The picker is filled by the first read, so an initial table is sent as part of the query.
	try {
		await load(initial, false);
	} catch (failure) {
		if (!signal.aborted) showErrors(form, failure);
	}
}
