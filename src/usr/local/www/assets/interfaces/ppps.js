/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Interfaces > PPPs (pinned interfaces_ppps.php and interfaces_ppps_edit.php). The list of PPP links with search, the add/edit
// editor as a tabbed modal (General, Link, Modem, Reset, Advanced; tabs follow the Link Type), Delete for an unused link and
// Connect, which starts or reconnects the links of the assigned interfaces with the saved settings. The cellular provider
// picker fills APN, phone number and credentials when mobile-broadband-provider-info is installed. Controls come from shared/ui.js.
import {registerForm} from '../shared/commands.js';
import {settingsForm} from '../shared/settings-form.js';
import {addButton, pageAdd, asIconButton, badge, countLabel, el, emptyState, errorOutput, hint, iconButton, labeled, modal, repeater, repeatRow,
	rowActions, tab, tabs, toolbar, toolbarFill, formCancel} from '../shared/ui.js';
import {table} from '../shared/page-parts.js';
import {message as translated} from '../shared/language.js';

const page = '/interfaces/ppps';
const endpoint = '/api/v1' + page;
const typeLabels = {ppp: 'PPP', pppoe: 'PPPoE', pptp: 'PPTP', l2tp: 'L2TP'};
let serial = 0;

// Which panels a link type shows (pinned page: modem fields for PPP, service name and reset for PPPoE, addresses for PPTP/L2TP).
const SECTIONS = [
	{key: 'general', tab: 'General', title: 'PPP Configuration', icon: 'ppp', description: 'Link type, interfaces and credentials.',
		fields: ['type', 'links', 'descr', 'username', 'password', 'secret', 'clearSecret']},
	{key: 'modem', tab: 'Modem', title: 'Modem', icon: 'modem', types: ['ppp'], description: 'Cellular or dial-up modem settings.',
		fields: ['country', 'providerplan', 'phone', 'apn', 'apnum', 'simpin', 'pinWait', 'initstr', 'connectTimeout']},
	{key: 'service', tab: 'General', title: 'Service', icon: 'service', types: ['pppoe'], description: 'PPPoE service name and Host-Uniq tag.',
		fields: ['provider', 'nullService', 'hostuniq']},
	{key: 'reset', tab: 'Reset', title: 'Periodic Reset', icon: 'reset', types: ['pppoe'], description: 'Reconnect the PPPoE link on a schedule.',
		fields: ['resetType', 'resetHour', 'resetMinute', 'resetDate', 'resetPreset']},
	{key: 'advanced', tab: 'Advanced', title: 'Advanced Configuration', icon: 'settings', description: 'Dial on demand, compression and MTU.',
		help: 'Causes mpd to adjust TCP SYN segments (tcpmssfix), compression and multilink options. MTU defaults to 1492; MRU is auto-negotiated by default; MRRU is set only for MLPPP connections. Bandwidth is set only for MLPPP connections and when links have different bandwidths.',
		fields: ['ondemand', 'idletimeout', 'uptime', 'vjcomp', 'tcpmssfix', 'shortseq', 'acfcomp', 'protocomp', 'multilinkSingle', 'mtuOverride']},
];

function linksEditor(state, typeOf) {
	return (values, spec) => {
		const repeat = repeater('Link Interface(s)', {columns: ['Interface', 'Local IP', 'Subnet', 'Gateway', 'Bandwidth', 'MTU', 'MRU', 'MRRU'],
			addLabel: 'Add link', addName: 'Add a link interface (MLPPP)', activate: () => add({})});
		const rows = [];
		const add = value => {
			if (rows.length >= spec.maxItems) return;
			const port = el('select');
			const fill = () => {
				const modem = typeOf() === 'ppp';
				const list = modem ? state.ports.modem : state.ports.network;
				const carp = modem ? [] : (state.ports.carp ?? []);
				const current = port.value || value.port || '';
				port.replaceChildren(...list.map(name => new Option(name, name)), ...carp.map(vip => new Option(`CARP ${vip.address} (${vip.role} VHID ${vip.vhid})`, vip.value)));
				if (current && !list.includes(current) && !carp.some(vip => vip.value === current)) port.add(new Option(current + ' (not present)', current));
				port.value = current || list[0] || '';
			};
			fill();
			const holder = el('div');
			const cells = [labeled(holder, translated('Link interface ') + (rows.length + 1), port)];
			const inputs = {port};
			for (const key of ['localip', 'subnet', 'gateway', 'bandwidth', 'mtu', 'mru', 'mrru']) {
				const input = el('input');
				input.value = value[key] ?? '';
				cells.push(labeled(holder, spec.items.fields[key].label + ' ' + (rows.length + 1), input));
				inputs[key] = input;
			}
			for (const cell of [...holder.children]) cell.querySelector('label')?.classList.add('visually-hidden');
			const row = {inputs, fill};
			const entry = repeatRow([...holder.children], iconButton('delete', 'Remove link', () => { entry.remove(); rows.splice(rows.indexOf(row), 1); }, 'danger'));
			row.entry = entry;
			rows.push(row);
			repeat.list.append(entry);
		};
		for (const value of (values.length ? values : [{}])) add(value);
		repeat.group.refill = () => rows.forEach(row => row.fill());
		return {group: repeat.group, read: () => rows.map(({inputs}) => Object.fromEntries(Object.entries(inputs)
			.filter(([key, input]) => key === 'port' || input.value !== '').map(([key, input]) => [key, input.value.trim()])))};
	};
}

// Tabs over the settings panels of a dialog form (page-local; liftable to the shared long-form editor of shared/ui.js).
function tabbedPanels(form, sections) {
	const panels = new Map([...form.querySelectorAll('[data-form-panel]')].map(panel => [panel.querySelector('[data-panel-title]')?.textContent, panel]));
	const names = [...new Set(sections.map(section => section.tab))];
	const strip = tabs('PPP editor sections');
	const links = new Map();
	const show = name => {
		for (const section of sections) {
			const panel = panels.get(section.title);
			if (panel) panel.dataset.tabHidden = section.tab === name ? '' : 'true';
		}
		for (const [key, link] of links) link.toggleAttribute('aria-current', key === name);
		for (const panel of panels.values()) panel.hidden = panel.dataset.tabHidden === 'true' || panel.dataset.typeHidden === 'true';
	};
	for (const name of names) {
		const link = tab(name, '#ppp-' + name.toLowerCase());
		link.addEventListener('click', event => { event.preventDefault(); show(name); });
		links.set(name, link);
		strip.append(link);
	}
	form.prepend(strip);
	return {panels, show, links};
}

function openEditor(content, state, row, operation, descriptor, api, signal, reload) {
	const editor = modal({host: content, signal, className: 'is-wide'});
	const dialog = editor.dialog;
	content.append(dialog);
	const values = row ? {...row, revision: state.revision, id: row.id} : {revision: state.revision, type: 'pppoe', links: [], resetType: '', resetPreset: '',
		resetHour: '0', resetMinute: '0'};
	let typeControl;
	const typeOf = () => typeControl?.value ?? values.type;
	const editors = {byName: {links: linksEditor(state, typeOf)}};
	settingsForm(dialog, {operation, descriptor: {...descriptor, choiceLabels: {type: typeLabels, resetType: {'': 'Disabled', custom: 'Custom', preset: 'Pre-set'},
		resetPreset: {'': 'Choose', monthly: 'Monthly (0 0 1 * *)', weekly: 'Weekly (0 0 * * 0)', daily: 'Daily (0 0 * * *)', hourly: 'Hourly (0 * * * *)'}}},
		values, title: row ? 'Edit ' + row.device : 'Add PPP', submit: 'Save', api, signal, fieldEditors: editors,
		sections: SECTIONS.map(({title, icon, description, help, fields}) => ({title, icon, description, help, fields})),
		saved: async () => { editor.close(); await reload('PPP saved. Connect to start or reconnect the links of assigned interfaces.'); }});
	const form = dialog.querySelector('form');
	const heading = dialog.querySelector('h2');
	heading.id = 'ppp-dialog-' + (++serial);
	editor.labelBy(heading);
	typeControl = form.querySelector('[name="type"], [data-computed="type"]');
	const id = form.querySelector('[name="id"], [data-computed="id"]');
	if (id) { id.type = 'hidden'; id.closest('[data-field]').hidden = true; }
	const view = tabbedPanels(form, SECTIONS);
	const links = form.querySelector('[data-repeat]');
	const applyType = () => {
		const type = typeOf();
		for (const section of SECTIONS) {
			const panel = view.panels.get(section.title);
			if (panel) panel.dataset.typeHidden = section.types && !section.types.includes(type) ? 'true' : '';
		}
		for (const name of ['secret', 'clearSecret']) form.querySelector(`[name="${name}"], [data-computed="${name}"]`)?.closest(
			'[data-field]')?.toggleAttribute('hidden', type !== 'l2tp');
		links?.refill?.();
		for (const [name, link] of view.links) link.hidden = !SECTIONS.some(section => section.tab === name && (!section.types || section.types.includes(type)));
		view.show([...view.links].find(([, link]) => link.getAttribute('aria-current') !== null && !link.hidden)?.[0] ?? 'General');
	};
	typeControl?.addEventListener('change', applyType);
	if (state.providers?.available) providerPicker(form, view.panels.get('Modem'), state, api, signal, values);
	else view.panels.get('Modem')?.append(hint(translated('The cellular provider list (mobile-broadband-provider-info) is not installed; enter the values from your provider.')));
	applyType();
	view.show('General');
	formCancel(form, () => editor.close());
	editor.open();
}

// Country, provider and plan from the bundled provider list; a plan fills APN, phone number, username and password.
function providerPicker(form, panel, state, api, signal, values) {
	if (!panel) return;
	const field = name => form.querySelector(`[name="${name}"], [data-computed="${name}"]`);
	const holder = el('div');
	const country = labeled(holder, translated('Country'), el('select'));
	country.add(new Option('Choose a country', ''));
	for (const code of state.providers.countries) country.add(new Option(code, code));
	country.value = values.country ?? '';
	const provider = labeled(holder, translated('Provider'), el('select'));
	const plan = labeled(holder, translated('Plan'), el('select'));
	holder.append(hint(translated('Select to fill in service provider data.')));
	let plans = [];
	const load = async query => (await api.request(endpoint + '/edit?' + new URLSearchParams(query), {signal})).providers;
	country.addEventListener('change', async () => {
		field('country').value = country.value;
		const data = await load({country: country.value});
		provider.replaceChildren(new Option('Choose a provider', ''), ...(data.list ?? []).map(name => new Option(name, name)));
	});
	provider.addEventListener('change', async () => {
		plans = (await load({country: country.value, provider: provider.value})).plans ?? [];
		plan.replaceChildren(new Option('Choose a plan', ''), ...plans.map((item, index) => new Option(item.name + (item.apn ? ' - ' + item.apn : ''), String(index))));
	});
	plan.addEventListener('change', () => {
		const item = plans[Number(plan.value)];
		if (!item) return;
		field('apn').value = item.apn; field('phone').value = item.phone; field('providerplan').value = item.name;
		field('username').value = item.username;
	});
	field('country')?.closest('[data-field]')?.toggleAttribute('hidden', true);
	panel.querySelector('[data-panel-description]')?.after(holder);
}

function deleteForm(row, state, descriptor, api, signal, reload) {
	const form = el('form');
	const submit = el('button', translated('Delete'));
	submit.type = 'submit';
	submit.setAttribute('aria-label', translated('Delete ') + row.device);
	asIconButton(submit, 'delete', 'danger');
	if (row.usedBy) { submit.disabled = true; submit.title = translated('In use by ') + row.usedBy.toUpperCase(); }
	form.append(submit, errorOutput('id'), errorOutput());
	registerForm(form, {descriptor, signal, computed: {revision: () => state.revision, id: () => row.id},
		confirmation: () => 'Delete the PPP link ' + row.device + '?',
		async execute(body) {
			await api.request(descriptor.path, {method: descriptor.method, command: 'removePpp', body, signal});
			if (!signal.aborted) await reload('PPP deleted.');
		}});
	if (row.usedBy) submit.disabled = true;
	return form;
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const ops = registry.operations ?? {};
	const reload = message => ctx.reload(message);
	const editorState = async id => api.request(endpoint + '/edit' + (id === null ? '' : '/' + id), {signal});
	const open = async row => openEditor(target, await editorState(row?.id ?? null), row, row ? 'editPpp' : 'createPpp', ops[row ? 'editPpp' : 'createPpp'], api, signal, reload);
	const bar = toolbar();
	const search = labeled(bar, translated('Search PPPs'), el('input'));
	search.type = 'search';
	search.placeholder = translated('Search PPPs…');
	const count = countLabel('PPP');
	bar.append(toolbarFill(), count);
	if (ops.createPpp) pageAdd(signal, bar, addButton(translated('Add PPP'), () => open(null)));
	if (ops.applyPpp && state.rows.some(row => row.usedBy)) {
		const connect = el('form');
		const submit = el('button', translated('Connect'));
		submit.type = 'submit';
		connect.append(submit, errorOutput());
		registerForm(connect, {descriptor: ops.applyPpp, signal, computed: {revision: () => state.revision}, async execute(body) {
			const receipt = await api.request(ops.applyPpp.path, {method: ops.applyPpp.method, command: 'applyPpp', body, signal});
			if (!signal.aborted) await reload(receipt.message);
		}});
		bar.append(connect);
	}
	const results = el('section');
	target.append(bar, results);
	const display = () => {
		const term = search.value.toLowerCase().trim();
		const body = [];
		for (const row of state.rows) {
			const ports = row.ports.join(', ');
			if (term && ![row.device, ports, row.descr, row.typeLabel].some(text => text.toLowerCase().includes(term))) continue;
			const status = state.status[row.device];
			const state_ = !row.usedBy ? badge('Not assigned') : status ? badge({up: 'Connected', connecting: 'Connecting', stopped: 'Stopped'}[status.state] ?? 'Unavailable',
				status.state === 'up' ? 'pass' : status.state === 'connecting' ? 'warn' : 'neutral') : badge(translated('Assigned to {name}', {name: row.usedBy.toUpperCase()}));
			const actions = rowActions();
			if (row.usedBy && ops.connectPppLink && ops.disconnectPppLink) {
				// Status > Interfaces "Connect"/"Disconnect" of one PPP interface.
				const act = (descriptor, command, done) => async () => {
					try {
						const receipt = await api.request(descriptor.path, {method: descriptor.method, command, body: {role: row.usedBy}, signal});
						if (!signal.aborted) await reload(receipt.message ?? done);
					} catch (error) {
						if (!signal.aborted) await reload(error.message ?? 'The PPP link could not do this now.');
					}
				};
				actions.append(iconButton('play', 'Connect ' + row.device, act(ops.connectPppLink, 'connectPppLink', 'Connected.')),
					iconButton('stop', 'Disconnect ' + row.device, act(ops.disconnectPppLink, 'disconnectPppLink', 'Disconnected.')));
			}
			if (ops.editPpp || ctx.permissions.pppEditor) actions.append(iconButton('edit', 'Edit ' + row.device, () => open(row)));
			if (ops.removePpp) actions.append(deleteForm(row, state, ops.removePpp, api, signal, reload));
			body.push([row.device, row.typeLabel, ports, row.descr, state_, actions]);
		}
		results.replaceChildren(body.length ? table(['Interface', 'Type', 'Interface(s)/Port(s)', 'Description', 'Status', 'Actions'], body, {sortable: [0, 1]})
			: emptyState(state.rows.length ? 'No matching PPPs.' : 'No PPPs yet.'));
		count.update(body.length);
	};
	search.addEventListener('input', display);
	display();
	// A direct link to /interfaces/ppps/edit[/id] opens the editor over the list.
	if (ctx.subPath.startsWith('/edit')) {
		const id = ctx.subPath.slice('/edit/'.length) || null;
		await open(id === null ? null : state.rows.find(row => row.id === id) ?? null);
	}
}
