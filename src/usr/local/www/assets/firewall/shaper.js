/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Firewall > Traffic Shaper > By Interface (1.2 firewall_shaper.php): the ALTQ tree of every shaped interface as one list,
// with the interface and queue editors of 1.2 as dialogs.
import {registerForm} from '../shared/commands.js';
import {message as t} from '../shared/language.js';
import {editorDialog, listToolbar, rowCommand} from '../shared/settings-form.js';
import {addButton, actionLink, badge, banner, el, emptyState, errorOutput, formActions, hint, iconButton, labeled, panel, rowActions,
	tableWrap} from '../shared/ui.js';
import {checkInput, field, flag, head, load, numberInput, rate, selectInput, text, textInput, unitSelect} from './shaper-common.js';

const PAGE = '/firewall/shaper';
const SCHEDULERS = ['HFSC', 'CBQ', 'FAIRQ', 'CODELQ', 'PRIQ'];
const NESTS = ['HFSC', 'CBQ'];
const SKIPPED = {
	disabled: 'The shaper is disabled.',
	unassigned: 'The interface is not enabled, so its queues are not loaded.',
	unsupported: 'The network driver of this interface does not support ALTQ, so its queues are not loaded.',
	'no-default': 'No default queue is set. The queues of this interface are not loaded until one queue is the default.',
};
const OPTIONS = [['red', 'Random Early Detection'], ['rio', 'Random Early Detection In and Out'], ['ecn', 'Explicit Congestion Notification'],
	['codel', 'Codel Active Queue']];
const CURVES = [['upperlimit', 'Upper Limit', 'Max bandwidth for queue.'], ['realtime', 'Real Time', 'Min bandwidth for queue.'],
	['linkshare', 'Link Share', 'B/W share of a backlogged queue.']];

const optionText = queue => [queue.default ? t('Default') : '', ...OPTIONS.filter(([name]) => queue[name]).map(([name]) => name.toUpperCase()),
	queue.borrow ? t('Borrow') : '', ...CURVES.filter(([name]) => queue.curves?.[name]).map(([, label]) => t(label))].filter(Boolean).join(', ');

function interfaceEditor(ctx, view, entry, saved) {
	const {target, api, signal} = ctx;
	const descriptor = view.operations.saveShaperInterface;
	const shaper = entry.shaper ?? {};
	editorDialog({host: target, signal}, body => {
		body.append(el('h2', t(entry.shaper ? 'Edit interface shaper' : 'Add interface shaper') + ': ' + entry.name));
		const form = el('form');
		const main = panel(t('Interface shaper'), false, {icon: 'shaper'});
		const enabled = field(main, 'enabled', t('Enable/Disable'), checkInput(entry.shaper ? shaper.enabled : true),
			t('Enable/disable discipline and its children'));
		const scheduler = field(main, 'scheduler', t('Scheduler Type'), selectInput(SCHEDULERS.map(name => [name, name]), shaper.scheduler ?? 'HFSC'),
			t('Changing this changes all child queues! Beware information can be lost.'));
		const bandwidth = field(main, 'bandwidth', t('Bandwidth'), numberInput(shaper.bandwidth, 0, undefined, 'any'), t('This is usually the interface speed.'));
		const unit = field(main, 'bandwidthtype', t('Bandwidth unit'), unitSelect(shaper.bandwidthtype, true));
		const qlimit = field(main, 'qlimit', t('Queue Limit'), numberInput(shaper.qlimit, 1));
		const tbr = field(main, 'tbrconfig', t('TBR Size'), numberInput(shaper.tbrconfig, 1),
			t('Size of the token bucket regulator in bytes. Empty: chosen from the bandwidth.'));
		const submit = el('button', t('Save'));
		submit.type = 'submit';
		form.append(main, formActions(submit), errorOutput('revision'), errorOutput('interface'));
		body.append(form);
		registerForm(form, {descriptor, signal, computed: {revision: () => view.data.revision, interface: () => entry.role, enabled: flag(enabled),
			scheduler: () => scheduler.value, bandwidth: text(bandwidth), bandwidthtype: () => unit.value, qlimit: text(qlimit), tbrconfig: text(tbr)},
		async execute(values) {
			await api.request(descriptor.path, {method: descriptor.method, command: 'saveShaperInterface', body: values, signal});
			if (!signal.aborted) await saved('Traffic shaper saved.');
		}});
	});
}

function queueEditor(ctx, view, entry, queue, parent, saved) {
	const {target, api, signal} = ctx;
	const descriptor = view.operations.saveShaperQueue;
	const scheduler = entry.shaper.scheduler;
	const values = queue ?? {};
	editorDialog({host: target, signal}, body => {
		body.append(el('h2', queue ? t('Edit queue {name}', {name: queue.name}) : t('Add queue under {name}', {name: parent || entry.name})));
		const form = el('form');
		const computed = {revision: () => view.data.revision, interface: () => entry.role, parent: () => queue ? undefined : parent || entry.role,
			original: () => queue?.name};
		const main = panel(t('Queue'), false, {icon: 'shaper', description: t('Interface {name}, scheduler {scheduler}', {name: entry.name, scheduler})});
		computed.enabled = flag(field(main, 'enabled', t('Enable/Disable'), checkInput(queue ? values.enabled : true), t('Enable/disable discipline and its children')));
		computed.newname = text(field(main, 'newname', t('Name'), textInput(values.name, 63), t('No spaces; 15 characters are plenty.')));
		if (scheduler !== 'HFSC') {
			computed.priority = text(field(main, 'priority', t('Priority'), numberInput(values.priority, 0, scheduler === 'PRIQ' ? 15 : 7),
				t(scheduler === 'PRIQ' ? 'Range 0 to 15; higher is preferred under overload.' : 'Range 0 to 7. The default is 1.')));
		}
		computed.qlimit = text(field(main, 'qlimit', t('Queue Limit'), numberInput(values.qlimit, 1), t('Queue limit in packets.')));
		computed.description = text(field(main, 'description', t('Description'), textInput(values.description, 255)));

		const options = panel(t('Scheduler options'), false, {icon: 'sliders', description: t('Select options for this queue')});
		if (!queue?.queues?.length) computed.default = flag(field(options, 'default', t('Default Queue'), checkInput(values.default)));
		for (const [name, label] of OPTIONS) computed[name] = flag(field(options, name, t(label), checkInput(values[name])));

		form.append(main, options);
		if (scheduler !== 'PRIQ') {
			const share = panel(t(scheduler === 'HFSC' ? 'Service Curve (sc)' : 'Bandwidth'), false, {icon: 'gauge',
				description: t('Choose the amount of bandwidth for this queue')});
			computed.bandwidth = text(field(share, 'bandwidth', t('Bandwidth'), numberInput(values.bandwidth, 0, undefined, 'any')));
			const unit = field(share, 'bandwidthtype', t('Bandwidth unit'), unitSelect(values.bandwidthtype, true));
			computed.bandwidthtype = () => unit.value;
			if (scheduler === 'CBQ') computed.borrow = flag(field(share, 'borrow', t('Borrow from other queues when available'), checkInput(values.borrow)));
			if (scheduler === 'FAIRQ') {
				computed.buckets = text(field(share, 'buckets', t('Number of buckets'), numberInput(values.buckets, 1), t('Number of buckets available')));
				computed.hogs = text(field(share, 'hogs', t('Hogs'), textInput(values.hogs, 24), t('Bandwidth limit for hosts to not saturate link, for example 5Mb.')));
			}
			form.append(share);
		}
		if (scheduler === 'HFSC') {
			const curves = panel(t('Service curves'), true, {icon: 'sliders',
				description: t('m2 is the assigned bandwidth; m1 and d (milliseconds) give an initial rate.')});
			curves.open = Boolean(values.curves);
			for (const [name, label, description] of CURVES) {
				const saved = values.curves?.[name];
				const on = field(curves, name, t(label), checkInput(saved), t(description));
				computed[name] = flag(on);
				const members = ['m1', 'd', 'm2'].map((member, index) => {
					const input = field(curves, name + (index + 1), t(label) + ' ' + member, textInput(saved?.[member], 24));
					computed[name + (index + 1)] = text(input);
					return input;
				});
				const toggle = () => members.forEach(input => { input.disabled = !on.checked; input.closest('[data-field]').hidden = !on.checked; });
				on.addEventListener('change', toggle);
				toggle();
			}
			form.append(curves);
		}
		const submit = el('button', t('Save'));
		submit.type = 'submit';
		form.append(formActions(submit), errorOutput('revision'), errorOutput('interface'), errorOutput('parent'), errorOutput('original'),
			errorOutput('linkshare'));
		body.append(form);
		registerForm(form, {descriptor, signal, computed, async execute(body) {
			await api.request(descriptor.path, {method: descriptor.method, command: 'saveShaperQueue', body, signal});
			if (!signal.aborted) await saved('Queue saved.');
		}});
	});
}

export async function render(ctx) {
	const view = await load(ctx, PAGE);
	if (!view) return;
	const {target, api, signal} = ctx;
	const {data, operations} = view;
	const saved = message => ctx.navigate(PAGE + location.search, t(message));
	const writable = Boolean(operations.saveShaperQueue);
	const shaped = data.interfaces.filter(entry => entry.shaper);
	const available = data.interfaces.filter(entry => !entry.shaper && entry.capable);

	const add = () => {
		const choice = selectInput(available.map(entry => [entry.role, entry.name]));
		const holder = el('div');
		labeled(holder, t('Interface to shape'), choice);
		return [holder.firstElementChild, addButton(t('Add shaper'), () => interfaceEditor(ctx, view, available.find(entry => entry.role === choice.value), saved))];
	};
	const tools = [];
	if (writable && available.length) tools.push(...add());
	const bar = listToolbar(...tools);
	if (writable && shaped.length && operations.resetShaper) {
		bar.append(rowCommand({icon: 'delete', label: t('Remove the traffic shaper'), command: 'resetShaper', descriptor: operations.resetShaper,
			values: {revision: data.revision}, danger: true, api, signal, done: () => saved('Traffic shaper removed.')}));
	}
	target.append(bar);

	if (!shaped.length) {
		if (!available.length) {
			target.append(emptyState(t('No interface can use ALTQ traffic shaping.'),
				t('None of the assigned interfaces has a driver that supports ALTQ queues. Limiters work on every interface.'),
				actionLink(t('Use limiters'), PAGE + '/limiters', 'gauge')));
		} else {
			target.append(emptyState(t('No traffic shaper is configured.'),
				t('Run a wizard to create a ready-made set of queues, or add a shaper to an interface and build the queues by hand.'),
				actionLink(t('Run a wizard'), PAGE + '/wizards', 'settings')));
		}
		return;
	}

	for (const entry of shaped) {
		if (entry.skipped) target.append(banner(entry.name + ': ' + t(SKIPPED[entry.skipped] ?? 'Not loaded.'), undefined, entry.skipped === 'disabled' ? 'info' : 'warn'));
	}
	const grid = el('table');
	head(grid, ['Interface / queue', 'Bandwidth', 'Priority', 'Options', 'Status', ...(writable ? ['Actions'] : [])]);
	const body = grid.createTBody();
	const selected = new URLSearchParams(location.search);
	const rows = [];
	for (const entry of shaped) {
		const shaper = entry.shaper;
		const line = body.insertRow();
		line.dataset.interface = entry.role;
		const name = line.insertCell();
		name.append(el('strong', entry.name), ' ', badge(shaper.scheduler, 'info'));
		line.insertCell().textContent = rate(shaper.bandwidth, shaper.bandwidthtype);
		line.insertCell();
		line.insertCell().textContent = shaper.qlimit ? t('Queue limit {number}', {number: shaper.qlimit}) : '';
		line.insertCell().append(badge(t(shaper.enabled ? 'Enabled' : 'Disabled'), shaper.enabled ? 'pass' : 'neutral'));
		if (writable) {
			const actions = rowActions(iconButton('edit', t('Edit shaper of {name}', {name: entry.name}), () => interfaceEditor(ctx, view, entry, saved)));
			if (shaper.scheduler !== 'CODELQ') {
				actions.append(iconButton('add', t('Add a queue on {name}', {name: entry.name}), () => queueEditor(ctx, view, entry, null, '', saved)));
			}
			if (operations.removeShaperQueue) {
				actions.append(rowCommand({icon: 'delete', label: t('Remove shaper from {name}', {name: entry.name}), command: 'removeShaperQueue',
					descriptor: operations.removeShaperQueue, values: {revision: data.revision, interface: entry.role}, danger: true, api, signal,
					done: () => saved('Traffic shaper removed.')}));
			}
			line.insertCell().append(actions);
		}
		const walk = (queues, depth) => {
			for (const queue of queues) {
				const row = body.insertRow();
				row.dataset.queue = queue.name;
				const cell = row.insertCell();
				cell.dataset.depth = String(depth);
				cell.style.paddingInlineStart = (depth * 1.5) + 'rem';
				cell.append(queue.name);
				if (queue.description) cell.append(el('div', queue.description));
				if (cell.lastElementChild) cell.lastElementChild.className = 'form-text';
				row.insertCell().textContent = rate(queue.bandwidth, queue.bandwidthtype);
				row.insertCell().textContent = queue.priority ?? '';
				row.insertCell().textContent = optionText(queue);
				row.insertCell().append(badge(t(queue.enabled ? 'Enabled' : 'Disabled'), queue.enabled ? 'pass' : 'neutral'));
				if (writable) {
					const actions = rowActions(iconButton('edit', t('Edit queue {name} on {interface}', {name: queue.name, interface: entry.name}),
						() => queueEditor(ctx, view, entry, queue, '', saved)));
					if (NESTS.includes(shaper.scheduler) && !queue.default) {
						actions.append(iconButton('add', t('Add a queue under {name}', {name: queue.name}), () => queueEditor(ctx, view, entry, null, queue.name, saved)));
					}
					if (operations.removeShaperQueue) {
						actions.append(rowCommand({icon: 'delete', label: t('Delete queue {name} on {interface}', {name: queue.name, interface: entry.name}),
							command: 'removeShaperQueue', descriptor: operations.removeShaperQueue,
							values: {revision: data.revision, interface: entry.role, name: queue.name}, danger: true, api, signal, done: () => saved('Queue deleted.')}));
					}
					row.insertCell().append(actions);
				}
				if (selected.get('if') === entry.role && selected.get('queue') === queue.name) rows.push(row);
				walk(queue.queues ?? [], depth + 1);
			}
		};
		walk(shaper.queues ?? [], 1);
	}
	target.append(tableWrap(grid), hint(t('Queues are matched to traffic by firewall rules (Ackqueue / Queue), including floating match rules.')));
	rows[0]?.scrollIntoView({block: 'center'});
}
