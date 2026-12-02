/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Firewall > Traffic Shaper > Limiters (1.2 firewall_shaper_vinterface.php): the dummynet limiters with their queues, and
// one editor per limiter or queue with the 1.2 fields: bandwidth by schedule, mask, queue management, scheduler, advanced.
import {registerForm} from '../shared/commands.js';
import {message as t} from '../shared/language.js';
import {editorDialog, listToolbar, rowCommand} from '../shared/settings-form.js';
import {addButton, badge, countLabel, el, emptyState, errorOutput, formActions, iconButton, labeled, panel, repeater, repeatRow, rowActions,
	tableWrap} from '../shared/ui.js';
import {checkInput, field, flag, head, load, numberInput, rate, selectInput, text, textInput, unitSelect, writeQuery} from './shaper-common.js';

const PAGE = '/firewall/shaper/limiters';
const MASKS = [['none', 'None'], ['srcaddress', 'Source addresses'], ['dstaddress', 'Destination addresses']];
const SWITCHES = [['ecn', 'ECN', 'Enable Explicit Congestion Notification (ECN)'], ['pie_onoff', 'ONOFF', 'Turn PIE on and off depending on queue load.'],
	['pie_capdrop', 'CAPDROP', 'Enable cap drop adjustment.'], ['pie_qdelay', 'QUEUE DELAY TYPE', 'Timestamps (checked) or departure rate estimation.'],
	['pie_pderand', 'PROB DERAND', 'Enable drop probability de-randomisation.']];
const MAX_BANDWIDTHS = 32;

const maskText = record => {
	if (!record.mask || record.mask === 'none') return '';
	const bits = [record.maskbits, record.maskbitsv6].filter(Boolean).map(value => '/' + value).join(' ');
	return t(record.mask === 'srcaddress' ? 'Source addresses' : 'Destination addresses') + (bits ? ' ' + bits : '');
};
const bandwidthText = record => (record.bandwidth ?? []).map(entry => rate(entry.bw, entry.bwscale)
	+ (entry.bwsched && entry.bwsched !== 'none' ? ' (' + entry.bwsched + ')' : '')).join(', ');

// The bandwidth entries of 1.2: rate, unit, schedule and burst; more than one needs a schedule each.
function bandwidthRows(container, entries, schedules) {
	const rows = [];
	const repeat = repeater(t('Bandwidth'), {columns: [t('Bandwidth'), t('Unit'), t('Schedule'), t('Burst')], addName: t('Add bandwidth'),
		help: t('With more than one entry every entry needs a schedule; the first active one applies.'),
		activate: () => { if (rows.length < MAX_BANDWIDTHS) add({bwscale: 'Mb'}); }});
	repeat.group.dataset.computed = 'bandwidth';
	const add = entry => {
		const number = rows.length + 1;
		const bw = numberInput(entry.bw, 1);
		const unit = unitSelect(entry.bwscale);
		const names = [...schedules, ...(entry.bwsched && entry.bwsched !== 'none' && !schedules.includes(entry.bwsched) ? [entry.bwsched] : [])];
		const schedule = selectInput([['none', t('none')], ...names.map(name => [name, name])], entry.bwsched || 'none');
		const burst = numberInput(entry.burst, 0);
		const holder = el('div');
		const cells = [[t('Bandwidth'), bw], [t('Unit'), unit], [t('Schedule'), schedule], [t('Burst'), burst]].map(([label, control]) => {
			labeled(holder, label + ' ' + number, control);
			const cell = control.closest('[data-field]');
			cell.querySelector('label').className = 'visually-hidden';
			return cell;
		});
		const item = {read: () => {
			const value = {bw: bw.value, bwscale: unit.value, bwsched: schedule.value};
			if (burst.value !== '') value.burst = burst.value;
			return value;
		}};
		const row = repeatRow(cells, iconButton('delete', t('Remove bandwidth {number}', {number}), () => {
			rows.splice(rows.indexOf(item), 1);
			row.remove();
		}, 'danger'));
		rows.push(item);
		repeat.list.append(row);
	};
	for (const entry of entries.length ? entries : [{bwscale: 'Mb'}]) add(entry);
	container.append(repeat.group, errorOutput('bandwidth'));
	return () => rows.map(item => item.read());
}

// An algorithm choice with its parameters shown for the selected one, and the switches it offers.
function algorithm(container, computed, record, name, label, help, catalog, chosen, switches) {
	const select = field(container, name, t(label), selectInput(Object.entries(catalog).map(([key, entry]) => [key, t(entry.label)]), chosen), t(help));
	computed[name] = () => select.value;
	const groups = {};
	for (const [key, entry] of Object.entries(catalog)) {
		const group = el('div');
		for (const [parameter, fallback] of Object.entries(entry.parameters)) {
			const element = 'param_' + key + '_' + parameter;
			const input = field(group, element, t(entry.label).split(' (')[0] + ' ' + parameter, numberInput(record[element], 0, undefined, 'any'));
			input.placeholder = fallback;
			computed[element] = () => select.value === key && input.value !== '' ? input.value : undefined;
		}
		groups[key] = group;
		container.append(group);
	}
	const refresh = () => {
		for (const [key, group] of Object.entries(groups)) group.hidden = key !== select.value;
		switches();
	};
	select.addEventListener('change', refresh);
	return {select, refresh, offers: flagName => catalog[select.value].switches.includes(flagName)};
}

function editor(ctx, view, pipe, queue, creating, saved) {
	const {target, api, signal} = ctx;
	const {data, operations} = view;
	const descriptor = operations.saveLimiter;
	const isQueue = creating === 'queue' || Boolean(queue);
	const record = (isQueue ? queue : pipe) ?? {};
	editorDialog({host: target, signal}, body => {
		body.append(el('h2', creating === 'queue' ? t('Add queue to {name}', {name: pipe.name}) : record.name
			? t(isQueue ? 'Edit limiter queue {name}' : 'Edit limiter {name}', {name: record.name}) : t('New limiter')));
		const form = el('form');
		const computed = {revision: () => data.revision, parent: () => isQueue ? pipe.name : undefined, original: () => record.name};
		const main = panel(t(isQueue ? 'Limiter queue' : 'Limiter'), false, {icon: 'shaper'});
		computed.enabled = flag(field(main, 'enabled', t('Enable'), checkInput(record.name ? record.enabled : true),
			t(isQueue ? 'Enable this queue' : 'Enable limiter and its children')));
		computed.newname = text(field(main, 'newname', t('Name'), textInput(record.name, 63)));
		if (!isQueue) computed.bandwidth = bandwidthRows(main, record.bandwidth ?? [], data.schedules);
		const mask = field(main, 'mask', t('Mask'), selectInput(MASKS.map(([key, label]) => [key, t(label)]), record.mask || 'none'),
			t('Source or destination gives every address its own pipe with these values.'));
		computed.mask = () => mask.value;
		const bits4 = field(main, 'maskbits', t('IPv4 mask bits'), numberInput(record.maskbits, 1, 32), '255.255.255.255/?');
		const bits6 = field(main, 'maskbitsv6', t('IPv6 mask bits'), numberInput(record.maskbitsv6, 1, 128));
		computed.maskbits = text(bits4);
		computed.maskbitsv6 = text(bits6);
		const masked = () => {
			for (const input of [bits4, bits6]) {
				input.disabled = mask.value === 'none';
				input.closest('[data-field]').hidden = input.disabled;
			}
		};
		mask.addEventListener('change', masked);
		masked();
		computed.description = text(field(main, 'description', t('Description'), textInput(record.description, 255)));

		const queuing = panel(t('Queue'), false, {icon: 'sliders'});
		const switchBox = el('div');
		const switches = new Map();
		let chosen;
		const refreshSwitches = () => {
			if (!chosen) return;
			for (const [name, input] of switches) {
				input.disabled = !chosen.offers(name);
				input.closest('[data-field]').hidden = input.disabled;
			}
		};
		const management = algorithm(queuing, computed, record, 'aqm', 'Queue Management Algorithm',
			'How packets are dropped when the queue fills, to reduce congestion.', data.queueManagement, record.aqm || 'droptail', refreshSwitches);
		let scheduler;
		if (!isQueue) {
			scheduler = algorithm(queuing, computed, record, 'sched', 'Scheduler', 'The order in which the packets of the queue are sent.',
				data.schedulers, record.sched || 'wf2q+', refreshSwitches);
		}
		// As 1.2: a limiter takes the switches of its scheduler, a queue those of its queue management.
		chosen = scheduler ?? management;
		computed.qlimit = text(field(queuing, 'qlimit', t('Queue length'), numberInput(record.qlimit, 1), t('Length of the queue in slots. May be left empty.')));
		for (const [name, label, help] of SWITCHES) {
			const input = field(switchBox, name, t(label), checkInput(record[name]), t(help));
			switches.set(name, input);
			computed[name] = flag(input);
		}
		queuing.append(switchBox);
		management.refresh();
		scheduler?.refresh();

		const advanced = panel(t('Advanced Options'), true, {icon: 'tools'});
		if (isQueue) {
			computed.weight = text(field(advanced, 'weight', t('Weight'), numberInput(record.weight, 1, 100),
				t('Share of this queue among the queues of the limiter, 1 to 100.')));
		} else {
			computed.delay = text(field(advanced, 'delay', t('Delay (ms)'), numberInput(record.delay, 0, 10000), t('Usually empty or zero.')));
		}
		computed.plr = text(field(advanced, 'plr', t('Packet Loss Rate'), numberInput(record.plr, 0, 1, '0.001'),
			t('Usually empty. 0.001 drops one packet in 1000.')));
		computed.buckets = text(field(advanced, 'buckets', t('Bucket size (slots)'), numberInput(record.buckets, 16, 65535),
			t('Usually empty. Increases the hash size.')));
		advanced.open = Boolean(record.weight || record.delay || record.plr || record.buckets);

		const submit = el('button', t('Save'));
		submit.type = 'submit';
		form.append(main, queuing, advanced, formActions(submit), errorOutput('revision'), errorOutput('parent'), errorOutput('original'));
		body.append(form);
		registerForm(form, {descriptor, signal, computed, async execute(values) {
			await api.request(descriptor.path, {method: descriptor.method, command: 'saveLimiter', body: values, signal});
			if (!signal.aborted) await saved('Limiter saved.');
		}});
	});
}

export async function render(ctx) {
	const view = await load(ctx, PAGE);
	if (!view) return;
	const {target, api, signal} = ctx;
	const {data, operations} = view;
	const saved = message => ctx.navigate(PAGE + location.search, t(message));
	const writable = Boolean(operations.saveLimiter);

	const search = el('input');
	search.type = 'search';
	search.value = new URLSearchParams(location.search).get('q') ?? '';
	const filters = el('div');
	labeled(filters, t('Search limiters'), search);
	const count = countLabel(t('limiter'), t('limiters'));
	const bar = listToolbar(...(writable ? [addButton(t('New limiter'), () => editor(ctx, view, null, null, 'pipe', saved))] : []));
	bar.prepend(filters.firstElementChild, count);
	if (writable && data.limiters.length && operations.resetLimiters) {
		bar.append(rowCommand({icon: 'delete', label: t('Delete all limiters'), command: 'resetLimiters', descriptor: operations.resetLimiters,
			values: {revision: data.revision}, danger: true, api, signal, done: () => saved('All limiters deleted.')}));
	}
	const results = el('div');
	target.append(bar, results);

	const display = () => {
		const term = search.value.trim().toLowerCase();
		const matches = record => [record.name, record.description, bandwidthText(record)].some(value => (value ?? '').toLowerCase().includes(term));
		const shown = data.limiters.filter(pipe => !term || matches(pipe) || pipe.queues.some(matches));
		count.update(shown.length);
		if (!shown.length) {
			results.replaceChildren(emptyState(t(data.limiters.length ? 'No limiters match the search.' : 'No limiters yet.'),
				data.limiters.length ? undefined : t('A limiter caps bandwidth with dummynet. Firewall rules use it as In / Out pipe.')));
			return;
		}
		const grid = el('table');
		head(grid, ['Name', 'Bandwidth', 'Mask', 'Queue management / Scheduler', 'Status', ...(writable ? ['Actions'] : [])]);
		const body = grid.createTBody();
		for (const pipe of shown) {
			for (const [record, child] of [[pipe, false], ...pipe.queues.map(queue => [queue, true])]) {
				const line = body.insertRow();
				line.dataset.limiter = record.name;
				const name = line.insertCell();
				if (child) {
					name.style.paddingInlineStart = '1.5rem';
					name.append(record.name);
				} else {
					name.append(el('strong', record.name));
				}
				if (record.description) {
					const note = el('div', record.description);
					note.className = 'form-text';
					name.append(note);
				}
				line.insertCell().textContent = child ? (record.weight ? t('Weight {number}', {number: record.weight}) : '') : bandwidthText(record);
				line.insertCell().textContent = maskText(record);
				const management = data.queueManagement[record.aqm || 'droptail']?.label ?? record.aqm;
				line.insertCell().textContent = child ? t(management) : t(management) + ' / ' + t(data.schedulers[record.sched || 'wf2q+']?.label ?? record.sched);
				line.insertCell().append(badge(t(record.enabled ? 'Enabled' : 'Disabled'), record.enabled ? 'pass' : 'neutral'));
				if (!writable) continue;
				const actions = rowActions(iconButton('edit', t('Edit {name}', {name: record.name}),
					() => editor(ctx, view, pipe, child ? record : null, '', saved)));
				if (!child) actions.append(iconButton('add', t('Add a queue to {name}', {name: record.name}), () => editor(ctx, view, pipe, null, 'queue', saved)));
				if (operations.removeLimiter) {
					actions.append(rowCommand({icon: 'delete', label: t('Delete {name}', {name: record.name}), command: 'removeLimiter',
						descriptor: operations.removeLimiter, values: {revision: data.revision, name: record.name}, danger: true, api, signal,
						done: () => saved('Limiter deleted.')}));
				}
				line.insertCell().append(actions);
			}
		}
		results.replaceChildren(tableWrap(grid));
	};
	search.addEventListener('input', () => {
		writeQuery({q: search.value});
		display();
	}, {signal});
	display();
}
