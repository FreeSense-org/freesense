/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Interfaces > VLANs, QinQs, LAGGs, Wireless, Bridges, GIFs, GREs and VXLANs: one list and one editor, described by the page data
// (columns, rows with what uses them, editor values and choices). A saved device is applied at once, as the pinned pages did.
import {registerForm} from '../shared/commands.js';
import {multiselectField, settingsForm} from '../shared/settings-form.js';
import {addLink, pageAdd, asIconButton, el, iconLink, labeled, rowActions, showWhen, toolbar, toolbarFill} from '../shared/ui.js';
import {table} from '../shared/page-parts.js';
import {message, serverMessage} from '../shared/language.js';

// Which rows apply for which values of other fields: [shown fields, deciding field, values that show them].
const conditions = {
	'interfaces-laggs': [[['failovermaster'], 'proto', ['failover']], [['lacptimeout'], 'proto', ['lacp']], [['lagghash'], 'proto', ['lacp', 'loadbalance']]],
	'interfaces-bridges': [[['proto', 'stp', 'maxage', 'fwdelay', 'hellotime', 'priority', 'holdcnt', 'ifpriority', 'ifpathcost'], 'enablestp', [true]]],
	'interfaces-vxlans': [[['remote-addr'], 'mode', ['unicast']], [['mcastgroup'], 'mode', ['multicast']]],
};

// The long bridge editor keeps the pinned groups: members first, the advanced and spanning tree options collapsed unless used.
function bridgeSections(values) {
	const advanced = ['maxaddr', 'timeout', 'span', 'edge', 'autoedge', 'ptp', 'autoptp', 'static', 'private', 'ip6linklocal'];
	const used = names => names.some(name => values[name] === true || (typeof values[name] === 'string' && values[name] !== '')
		|| (Array.isArray(values[name]) && values[name].length > 0));
	return [
		{title: message('Bridge Configuration'), icon: 'interfaces', fields: ['members', 'descr']},
		{title: message('Advanced Configuration'), icon: 'settings', fields: advanced, disclosure: true, open: used(advanced)},
		{title: message('RSTP/STP'), icon: 'settings', fields: ['enablestp', 'proto', 'stp', 'maxage', 'fwdelay', 'hellotime', 'priority', 'holdcnt', 'ports'],
			disclosure: true, open: values.enablestp === true},
	];
}

function saved(receipt, text) {
	const why = receipt.pending ? Object.entries(receipt.pending).map(([name, reason]) => name + ': ' + serverMessage(reason)).join(' ')
		: serverMessage(receipt.message);
	const state = receipt.native === 'pending' ? message(text) + ' ' + message('Not applied yet.') + ' ' + why : message(text);
	return receipt.firewall ? state + ' ' + message('Apply the firewall changes (Firewall > Rules) to update the VXLAN permit.') : state;
}

function selectField(choices) {
	return (value, spec, name) => {
		const holder = el('div');
		const select = el('select');
		select.dataset.computed = name;
		for (const [key, text] of choices) select.add(new Option(message(text), key));
		if (value && !choices.some(([key]) => key === value)) select.add(new Option(value + ' (' + message('unavailable') + ')', value));
		select.value = value || choices[0]?.[0] || '';
		labeled(holder, spec.label, select);
		return {group: holder.firstElementChild, read: () => select.value};
	};
}

function removeButton(ctx, row, state, operation, descriptor) {
	const form = el('form'), button = el('button', message('Delete'));
	button.type = 'submit';
	button.disabled = true;
	button.setAttribute('aria-label', message('Delete') + ' ' + row.name);
	asIconButton(button, 'delete', 'danger');
	const error = el('p');
	error.dataset.formError = '';
	error.setAttribute('role', 'alert');
	form.append(button, error);
	registerForm(form, {descriptor, signal: ctx.signal, computed: {revision: () => state.revision, id: () => row.id},
		confirmation: () => message('Delete') + ' ' + row.name + '?',
		async execute(body) {
			const receipt = await ctx.api.request(descriptor.path, {method: descriptor.method, command: operation, body, signal: ctx.signal});
			if (!ctx.signal.aborted) await ctx.navigate(ctx.def.path, saved(receipt, 'Deleted.'));
		}});
	return form;
}

export async function render(ctx) {
	const {api, signal, target} = ctx;
	const page = ctx.def.path;
	const listing = ctx.subPath === '';
	const [state, registry] = await Promise.all([api.request('/api/v1' + page + ctx.subPath, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	// Command names follow the singular word of the page: createVlan, editVlan, removeVlan.
	const word = {VLAN: 'Vlan', QinQ: 'Qinq', LAGG: 'Lagg', bridge: 'Bridge', GIF: 'Gif', GRE: 'Gre', VXLAN: 'Vxlan', 'Wireless Interface': 'Wireless'}[state.singular];
	const ops = registry.operations;
	if (!listing) {
		const editing = state.id !== null;
		const operation = (editing ? 'edit' : 'create') + word;
		ctx.setTitle(message(state.title) + ' - ' + message(editing ? 'Edit' : 'Add'));
		if (!ops[operation]) {
			target.append(el('p', message('You may view this list but not change it.')));
			return;
		}
		const editors = {};
		for (const [name, choices] of Object.entries(state.choices)) {
			if (!choices.length && ops[operation].fields[name]?.type === 'list') {
				editors[name] = multiselectField([]);
				continue;
			}
			const spec = ops[operation].fields[name];
			if (!spec || spec.type === 'enum' && spec.choices.length) {
				if (spec) (ops[operation].choiceLabels ??= {})[name] = Object.fromEntries(choices);
				continue;
			}
			const shown = choices.map(([key, text]) => [key, message(text)]);
			editors[name] = spec.type === 'list' ? multiselectField(shown) : selectField(shown);
		}
		settingsForm(target, {operation, descriptor: ops[operation], api, signal, title: message(state.singular + ' Configuration'),
			values: {...state.values, revision: state.revision, ...(editing ? {id: state.id} : {})}, submit: message('Save'),
			fieldEditors: {byName: editors}, sections: ctx.def.id === 'interfaces-bridges' ? bridgeSections(state.values) : [],
			saved: receipt => ctx.navigate(page, saved(receipt, 'Saved.'))});
		const id = target.querySelector('input[name="id"]');
		if (id) {
			id.type = 'hidden';
			id.closest('[data-field]').hidden = true;
		}
		const form = target.querySelector('form');
		for (const [fields, decider, values] of conditions[ctx.def.id] ?? []) {
			showWhen(form, fields, current => values.includes(current[decider]));
		}
		return;
	}
	const search = el('input');
	search.type = 'search';
	search.value = new URLSearchParams(location.search).get('q') ?? '';
	const searchBox = el('div');
	labeled(searchBox, message('Search'), search);
	const bar = toolbar(searchBox, toolbarFill());
	if (ops['create' + word]) pageAdd(signal, bar, addLink(message('Add'), page + '/edit'));
	target.append(bar);
	const rows = state.rows.map(row => {
		const actions = [];
		if (ops['edit' + word]) {
			const edit = iconLink('edit', message('Edit') + ' ' + row.name, page + '/edit/' + row.id);
			edit.dataset.page = '';
			actions.push(edit);
		}
		if (ops['remove' + word]) actions.push(removeButton(ctx, row, state, 'remove' + word, ops['remove' + word]));
		return [row.name, ...row.cells, row.uses.join(', '), rowActions(...actions)];
	});
	const grid = table([message('Device'), ...state.columns.map(name => message(name)), message('Used by'), 'Actions'], rows,
		{sortable: true, empty: message('No entries yet.')});
	target.append(grid);
	const filter = () => {
		const needle = search.value.toLowerCase();
		for (const line of grid.querySelectorAll('tbody tr')) {
			// Search the device and its data columns; header sorting can change their row order.
			const values = Array.from(line.cells).slice(0, 1 + state.columns.length);
			line.hidden = !values.map(cell => cell.textContent).join(' ').toLowerCase().includes(needle);
		}
		const url = new URL(location.href);
		if (needle) url.searchParams.set('q', search.value);
		else url.searchParams.delete('q');
		history.replaceState(history.state, '', url);
	};
	search.addEventListener('input', filter, {signal});
	if (search.value) filter();
}
