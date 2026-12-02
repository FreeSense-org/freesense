/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Firewall > Schedules, as on 1.2: the list with each schedule's ranges, and one editor per schedule with a month calendar
// (single dates, or a weekday name for every such day), a start and stop time and the configured ranges.
import {applyChanges} from '../shared/apply-changes.js';
import {registerForm} from '../shared/commands.js';
import {message as t} from '../shared/language.js';
import {editorDialog, listToolbar, rowCommand} from '../shared/settings-form.js';
import {addButton, badge, button, control, countLabel, el, emptyState, errorOutput, formActions, hint, iconButton, inputGroup, labeled, pager, panel,
	rowActions, tableWrap} from '../shared/ui.js';

const PAGE = '/firewall/schedules';
const PER_PAGE = 25;
const MAX_RANGES = 99;
// The stored month and day lists of one range are at most this long (server rule).
const MAX_LIST = 400;
const MINUTES = ['00', '15', '30', '45', '59'];

const locale = () => document.documentElement.lang || 'en-US';
const dateName = (options, date) => new Intl.DateTimeFormat(locale(), {...options, timeZone: 'UTC'}).format(date);
// 2024-01-01 was a Monday.
const weekday = (position, width = 'short') => dateName({weekday: width}, new Date(Date.UTC(2024, 0, position)));
const month = number => dateName({month: 'long'}, new Date(Date.UTC(2024, number - 1, 1)));
const numbers = list => String(list ?? '').split(',').filter(Boolean).map(Number);

// Runs of consecutive values read as "first - last".
function runs(items, follows) {
	const result = [];
	for (const item of items) {
		const last = result.at(-1);
		if (last && follows(last.at(-1), item)) last.push(item);
		else result.push([item]);
	}
	return result;
}

export function rangeDays(range) {
	const months = numbers(range.month), days = numbers(range.day);
	if (months.length || days.length) {
		const dates = months.map((value, index) => [value, days[index]]);
		return runs(dates, (a, b) => a[0] === b[0] && b[1] === a[1] + 1).map(run => month(run[0][0]) + ' ' + run[0][1]
			+ (run.length > 1 ? ' - ' + run.at(-1)[1] : '')).join(', ');
	}
	const positions = numbers(range.position).sort((a, b) => a - b);
	if (!positions.length) return t('Every day');
	return runs(positions, (a, b) => b === a + 1).map(run => weekday(run[0]) + (run.length > 1 ? ' - ' + weekday(run.at(-1)) : '')).join(', ');
}

const rangeTime = range => range.hour ? range.hour.replace('-', ' - ') : t('All day');
const weekly = range => !range.month && !range.day;

function select(options, value, label) {
	const node = el('select');
	for (const [key, text] of options) node.add(new Option(text, key));
	node.value = value;
	if (label) node.setAttribute('aria-label', label);
	return node;
}

function timeField(target, label, minutesLabel, hours, minutes) {
	const hour = select(Array.from({length: 24}, (_, index) => [String(index), String(index)]), hours);
	const minute = select(MINUTES.map(value => [value, value]), minutes, minutesLabel);
	labeled(target, label, hour);
	const group = inputGroup();
	hour.replaceWith(group);
	group.append(hour, el('span', ':'), control(minute));
	group.children[1].className = 'input-group-text';
	return () => ({hour: Number(hour.value), minute: minute.value, text: hour.value + ':' + minute.value});
}

// The calendar of the next twelve months. `selected.weekdays` holds 1-7, `selected.dates` the "month/day" keys.
function builder(start, changed) {
	const selected = {weekdays: new Set(), dates: new Map()};
	const box = el('div');
	box.dataset.scheduleBuilder = '';
	const left = el('div'), right = el('div');
	const [year, first] = start.split('-').map(Number);
	const months = Array.from({length: 12}, (_, index) => new Date(Date.UTC(year, first - 1 + index, 1)));
	const picker = select(months.map((date, index) => [String(index), dateName({month: 'long', year: 'numeric'}, date)]), '0');
	labeled(left, t('Month'), picker);
	const grid = el('div');
	grid.dataset.scheduleCalendar = '';
	grid.setAttribute('role', 'group');
	left.append(grid, hint(t('Click a date to select only that date, or a weekday name to select every such day.')));

	const problem = errorOutput();
	problem.removeAttribute('data-form-error');
	const summary = hint('');
	summary.setAttribute('role', 'status');
	const refresh = () => {
		for (const cell of grid.querySelectorAll('button')) {
			const position = Number(cell.dataset.weekday), date = cell.dataset.date;
			const week = selected.weekdays.has(position), single = Boolean(date) && selected.dates.has(date);
			cell.setAttribute('aria-pressed', String(date ? week || single : week));
			cell.dataset.selected = date && week ? 'week' : single || (!date && week) ? 'date' : '';
		}
		const parts = [...selected.weekdays].sort((a, b) => a - b).map(position => weekday(position));
		if (selected.dates.size) parts.push(t(selected.dates.size === 1 ? '{count} date' : '{count} dates', {count: selected.dates.size}));
		summary.textContent = parts.length ? t('Selected: {days}', {days: parts.join(', ')}) : '';
		problem.textContent = '';
	};
	const draw = () => {
		const date = months[Number(picker.value)];
		const y = date.getUTCFullYear(), m = date.getUTCMonth();
		grid.setAttribute('aria-label', dateName({month: 'long', year: 'numeric'}, date));
		grid.replaceChildren();
		for (let position = 1; position <= 7; position++) {
			const head = el('button', weekday(position));
			head.type = 'button';
			head.dataset.weekday = String(position);
			head.setAttribute('aria-label', t('Every {weekday}', {weekday: weekday(position, 'long')}));
			head.addEventListener('click', () => {
				if (!selected.weekdays.delete(position)) selected.weekdays.add(position);
				refresh();
			});
			grid.append(head);
		}
		for (let blank = (date.getUTCDay() + 6) % 7; blank > 0; blank--) grid.append(el('span'));
		for (let day = 1; day <= new Date(Date.UTC(y, m + 1, 0)).getUTCDate(); day++) {
			const position = (new Date(Date.UTC(y, m, day)).getUTCDay() + 6) % 7 + 1;
			const cell = el('button', String(day));
			cell.type = 'button';
			cell.dataset.weekday = String(position);
			cell.dataset.date = (m + 1) + '/' + day;
			cell.setAttribute('aria-label', month(m + 1) + ' ' + day);
			cell.addEventListener('click', () => {
				// As on 1.2: a day of a selected weekday takes the weekday out again.
				if (selected.weekdays.delete(position)) refresh();
				else {
					if (!selected.dates.delete(cell.dataset.date)) selected.dates.set(cell.dataset.date, [m + 1, day]);
					refresh();
				}
			});
			grid.append(cell);
		}
		refresh();
	};
	picker.addEventListener('change', draw);

	const from = timeField(right, t('Start time'), t('Start minutes'), '0', '00');
	const until = timeField(right, t('Stop time'), t('Stop minutes'), '23', '59');
	right.append(hint(t('A full day is 0:00 to 23:59.')));
	const description = labeled(right, t('Range description'), el('input'));
	description.maxLength = 200;
	const clear = () => {
		selected.weekdays.clear();
		selected.dates.clear();
		description.value = '';
		problem.textContent = '';
		refresh();
	};
	const add = () => {
		const begin = from(), end = until();
		const dates = [...selected.dates.values()].sort((a, b) => a[0] - b[0] || a[1] - b[1]);
		const common = {hour: begin.text + '-' + end.text, ...(description.value ? {rangedescr: description.value} : {})};
		const ranges = [];
		if (dates.length) ranges.push({month: dates.map(date => date[0]).join(','), day: dates.map(date => date[1]).join(','), ...common});
		if (selected.weekdays.size) ranges.push({position: [...selected.weekdays].sort((a, b) => a - b).join(','), ...common});
		if (!ranges.length) problem.textContent = t('Select at least one day before adding a time.');
		else if (begin.hour > end.hour) problem.textContent = t('The start hour cannot be later than the stop hour.');
		else if (begin.hour === end.hour && Number(begin.minute) > Number(end.minute)) problem.textContent = t('The start minute cannot be later than the stop minute.');
		else if (ranges.some(range => (range.month?.length ?? 0) > MAX_LIST || (range.day?.length ?? 0) > MAX_LIST)) {
			problem.textContent = t('Too many dates for one time range. Add them in several ranges.');
		} else {
			problem.textContent = changed(ranges) ?? '';
			if (!problem.textContent) clear();
		}
	};
	const buttons = el('div');
	buttons.dataset.scheduleButtons = '';
	buttons.append(button(t('Clear selection'), clear), addButton(t('Add time'), add));
	right.append(summary, problem, buttons);
	box.append(left, right);
	// Enter in the range description adds the range; it must not save the whole schedule.
	description.addEventListener('keydown', event => {
		if (event.key !== 'Enter') return;
		event.preventDefault();
		add();
	});
	draw();
	return box;
}

function editor({host, signal, api, operations, draft, row, saved}) {
	const descriptor = operations.saveSchedule;
	const ranges = (row?.timerange ?? []).map(range => ({...range}));
	editorDialog({host, signal}, body => {
		body.append(el('h2', t(row ? 'Edit schedule' : 'Add schedule')));
		const form = el('form');
		const main = panel(t('Schedule'), false, {icon: 'schedule'});
		const name = labeled(main, t('Schedule Name'), el('input'));
		name.name = 'name';
		name.value = row?.name ?? '';
		name.maxLength = 31;
		name.closest('[data-field]').dataset.required = '';
		const used = Boolean(row?.rules.length);
		name.readOnly = used;
		main.append(hint(t(used ? 'This schedule is in use so the name may not be modified!'
			: 'The name of the schedule may only consist of the characters "a-z, A-Z, 0-9 and _".')), errorOutput('name'));
		const description = labeled(main, t('Description'), el('input'));
		description.name = 'descr';
		description.value = row?.descr ?? '';
		description.maxLength = 255;
		main.append(errorOutput('descr'), errorOutput('original'));

		const configured = panel(t('Time ranges'), false, {icon: 'time'});
		const list = el('div');
		list.dataset.computed = 'ranges';
		list.tabIndex = -1;
		const draw = () => {
			if (!ranges.length) {
				list.replaceChildren(emptyState(t('No time ranges yet.'), t('Pick days and a time above, then choose Add time.')));
				return;
			}
			const grid = el('table');
			const head = grid.createTHead().insertRow();
			for (const [position, title] of ['Days', 'Time', 'Range description', 'Actions'].entries()) {
				const cell = el('th', t(title));
				cell.scope = 'col';
				if (position === 3) cell.className = 'fs-actions-col';
				head.append(cell);
			}
			const lines = grid.createTBody();
			ranges.forEach((range, index) => {
				const line = lines.insertRow();
				const days = line.insertCell();
				days.append(badge(t(weekly(range) ? 'Weekly' : 'Dates'), 'info'), ' ' + rangeDays(range));
				line.insertCell().textContent = rangeTime(range);
				const text = control(el('input'));
				text.value = range.rangedescr ?? '';
				text.maxLength = 200;
				text.setAttribute('aria-label', t('Description of time range {number}', {number: index + 1}));
				text.addEventListener('input', () => { range.rangedescr = text.value; });
				line.insertCell().append(text);
				const remove = iconButton('delete', t('Remove time range {number}', {number: index + 1}), () => {
					ranges.splice(index, 1);
					draw();
					list.focus();
				}, 'danger');
				line.insertCell().append(rowActions(remove));
			});
			list.replaceChildren(tableWrap(grid));
		};
		const added = panel(t('Add time range'), false, {icon: 'add'});
		added.append(builder(draft.now, more => {
			if (ranges.length + more.length > MAX_RANGES) return t('A schedule holds at most {number} time ranges.', {number: MAX_RANGES});
			ranges.push(...more);
			draw();
			return '';
		}));
		configured.append(list, errorOutput('ranges'));
		const submit = el('button', t('Save schedule'));
		submit.type = 'submit';
		form.append(main, added, configured, formActions(submit), errorOutput('revision'));
		body.append(form);
		draw();
		registerForm(form, {descriptor, signal, computed: {revision: () => draft.revision, original: () => row?.name ?? '',
			ranges: () => ranges.map(range => Object.fromEntries(Object.entries(range).filter(([, value]) => value !== '')))},
		async execute(values) {
			const receipt = await api.request(descriptor.path, {method: descriptor.method, command: 'saveSchedule', body: values, signal});
			if (!signal.aborted) await saved(receipt);
		}});
	});
}

export async function render(ctx) {
	const {target: content, api, signal} = ctx;
	const [draft, registry] = await Promise.all([api.request('/api/v1' + PAGE, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const operations = registry.operations;
	await applyChanges(content, {operations, operation: 'applyFirewallRules', api, signal});
	if (signal.aborted) return;
	const saved = text => ctx.navigate(PAGE + location.search, t(text));
	const open = row => editor({host: content, signal, api, operations, draft, row, saved: () => saved('Schedule saved.')});
	const writable = Boolean(operations.saveSchedule);

	const lead = el('div');
	lead.className = 'mb-5';
	lead.append(hint(t('Schedules act as placeholders for time ranges to be used in firewall rules.')));
	content.append(lead);
	const search = el('input');
	search.type = 'search';
	search.value = new URLSearchParams(location.search).get('q') ?? '';
	const filters = el('div');
	labeled(filters, t('Search schedules'), search);
	const count = countLabel(t('schedule'), t('schedules'));
	const bar = listToolbar(...(writable ? [addButton(t('Add schedule'), () => open(null))] : []));
	bar.prepend(filters.firstElementChild, count);
	const results = el('div');
	const zone = hint(t('Times are in the time zone {zone}. Appliance time now: {time}.', {zone: draft.timezone, time: draft.now}));
	zone.classList.add('mt-5');
	content.append(bar, results, zone);

	let page = 1;
	const display = () => {
		const term = search.value.trim().toLowerCase();
		const shown = draft.schedules.filter(row => !term || [row.name, row.descr, ...row.timerange.map(range => rangeDays(range) + ' ' + rangeTime(range)
			+ ' ' + (range.rangedescr ?? ''))].some(text => text.toLowerCase().includes(term)));
		count.update(shown.length);
		if (!shown.length) {
			results.replaceChildren(emptyState(t(draft.schedules.length ? 'No schedules match the search.' : 'No schedules yet.')));
			return;
		}
		const last = Math.max(1, Math.ceil(shown.length / PER_PAGE));
		page = Math.min(page, last);
		const grid = el('table');
		const head = grid.createTHead().insertRow();
		const columns = ['Status', 'Name', 'Range: Date / Times / Name', 'Description', ...(writable || operations.removeSchedule ? ['Actions'] : [])];
		for (const title of columns) {
			const cell = el('th', t(title));
			cell.scope = 'col';
			if (title === 'Actions') cell.className = 'fs-actions-col';
			head.append(cell);
		}
		const body = grid.createTBody();
		for (const row of shown.slice((page - 1) * PER_PAGE, page * PER_PAGE)) {
			const line = body.insertRow();
			const state = badge(t(row.active ? 'Active' : 'Inactive'), row.active ? 'pass' : 'neutral');
			state.title = t(row.active ? 'Schedule is currently active' : 'Schedule is currently not active');
			line.insertCell().append(state);
			line.insertCell().textContent = row.name;
			const ranges = line.insertCell();
			for (const range of row.timerange) {
				ranges.append(el('div', [rangeDays(range), rangeTime(range), range.rangedescr].filter(Boolean).join(' / ')));
			}
			line.insertCell().textContent = row.descr;
			if (columns.length < 5) continue;
			const actions = rowActions();
			if (writable) actions.append(iconButton('edit', t('Edit schedule {name}', {name: row.name}), () => open(row)));
			if (operations.removeSchedule) {
				actions.append(rowCommand({icon: 'delete', label: t('Delete schedule {name}', {name: row.name}), command: 'removeSchedule',
					descriptor: operations.removeSchedule, values: {revision: draft.revision, name: row.name}, danger: true, api, signal,
					done: () => saved('Schedule deleted.')}));
			}
			line.insertCell().append(actions);
		}
		results.replaceChildren(tableWrap(grid), pager(page, last, target => { page = target; display(); }));
	};
	search.addEventListener('input', () => {
		const query = new URLSearchParams(location.search);
		if (search.value) query.set('q', search.value);
		else query.delete('q');
		history.replaceState(history.state, '', location.pathname + (query.size ? '?' + query : ''));
		page = 1;
		display();
	}, {signal});
	display();
}
