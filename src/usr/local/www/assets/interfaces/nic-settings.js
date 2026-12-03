/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {registerForm} from '../shared/commands.js';
import {actionLink, asIconButton, badge as sharedBadge, button, card, el, errorOutput, modal, pillTabs, rowActions, searchField, toolbar, toolbarFill, toSwitch} from '../shared/ui.js';
import {icon} from '../shared/icons.js';
import {classes, tableFrame} from '../shared/diagnostic-filters.js';
import {message as translated, formatNumber} from '../shared/language.js';

const page = '/interfaces/nic-settings';
const base = '/api/v1' + page;
const PAGE_SIZE = 25;
const SETTINGS = {
	checksum: 'Checksum offload', tso: 'TCP segmentation offload (TSO)', lro: 'Large receive offload (LRO)',
	vlan: 'VLAN hardware acceleration', wol: 'Wake-on-LAN magic packet', ipsec: 'Inline IPsec offload (experimental)',
};
const SHORT = {checksum: 'Checksum', tso: 'TSO', lro: 'LRO', vlan: 'VLAN', wol: 'WoL', ipsec: 'IPsec'};
const CHIPS = ['checksum', 'tso', 'lro', 'vlan', 'ipsec'];
const COUNTERS = {
	rx_missed: 'Missed (receive FIFO full)', rx_no_buffers: 'No receive buffers', rx_overruns: 'Receive overruns',
	dropped: 'Dropped by the driver', tx_ring_drops: 'Transmit ring drops', tx_no_descriptors: 'Transmit ring full',
	tx_watchdog: 'Transmit watchdog resets',
};
const REBOOT_NOTE = ' Queue and descriptor changes take effect after a reboot.';
let sequence = 0;

function node(tag, text, className = '') {
	const item = el(tag, text);
	if (className) classes(item, className);
	return item;
}

function badge(text, kind = 'info') {
	return sharedBadge(text, {up: 'pass', down: 'block', info: 'info'}[kind] ?? 'neutral');
}

function adapterName(row) {
	return (row.assignment || 'Unassigned') + ' (' + row.device + ')';
}

function tuningValue(control, value) {
	if (control?.choices && Object.hasOwn(control.choices, value)) return control.choices[value];
	return value === '' || value === '0' ? 'driver default' : value;
}

function whenStyled(signal) {
	const existing = document.querySelector('link[data-nic-settings]');
	if (existing) return Promise.resolve();
	return new Promise(resolve => {
		const link = el('link');
		link.rel = 'stylesheet';
		link.href = '/assets/interfaces/nic-settings.css';
		link.dataset.nicSettings = '';
		link.addEventListener('load', resolve, {once: true});
		link.addEventListener('error', resolve, {once: true});
		signal.addEventListener('abort', resolve, {once: true});
		document.head.append(link);
	});
}

export async function nicSettingsPage(content, api, signal, view, announce) {
	const [, state0, profile0, forms] = await Promise.all([whenStyled(signal), api.request(base, {signal}),
		api.request(base + '/profile', {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const state = {inventory: state0, profile: profile0, page: 0, search: '', assigned: ''};
	const ops = forms.operations ?? {};
	const context = {content, api, signal, announce, ops, state};

	const tabs = pillTabs('NIC Settings');
	for (const [key, title, path] of [['adapters', 'Adapters', page], ['profile', 'Profile', page + '/profile']]) {
		const link = el('a', translated(title));
		link.href = path;
		link.dataset.page = '';
		if (key === view) link.setAttribute('aria-current', 'page');
		tabs.append(link);
	}
	content.append(tabs);
	if (view === 'profile') profileTab(context);
	else adaptersTab(context);
}

function profileLabel(profile) {
	return profile.profiles.find(item => item.id === profile.profile)?.label ?? profile.profile;
}

// One offload as the shared badge: green with a tick when on, quiet with a cross when off, struck through with a ban sign when the
// adapter cannot do it; a pen marks a value set on this adapter. The full state is the tooltip and the accessible name.
function chip(label, kind, custom, title) {
	const item = sharedBadge('', {on: 'pass', off: 'neutral', na: 'neutral'}[kind]);
	item.dataset.offload = kind;
	item.title = title;
	const hidden = node('span', title, 'visually-hidden');
	const visible = node('span', translated(label));
	visible.setAttribute('aria-hidden', 'true');
	item.append(icon({on: 'check', off: 'close', na: 'revocation'}[kind]), visible, hidden);
	if (custom) item.append(icon('edit'));
	return item;
}

function offloadChips(row) {
	const box = node('div', undefined, 'nic-offloads');
	for (const setting of CHIPS) {
		const offload = row.offloads?.[setting];
		if (setting === 'ipsec' && !offload) continue;
		const supported = offload?.supported === true;
		const on = supported && offload.on === true;
		const custom = supported && offload.custom === true;
		const status = translated(!supported ? 'not supported' : on ? 'on' : 'off');
		box.append(chip(SHORT[setting], !supported ? 'na' : on ? 'on' : 'off', custom,
			translated(SETTINGS[setting]) + ': ' + status + (custom ? ' ' + translated('(set on this adapter)') : '')));
	}
	if (row.tuned) {
		const tag = node('span', 'tuned', 'nic-custom');
		tag.title = translated('Driver tuning is set on this adapter');
		box.append(tag);
	}
	return box;
}

function adaptersTab(context) {
	const {content, state, api, signal} = context;
	const section = card('Network adapters', {icon: 'network'});
	const {box: searchBox, input: search} = searchField('Search adapters, drivers, MAC addresses…', 'Search adapters, drivers, MAC addresses…');
	search.id = 'nic-search';
	const filter = el('select');
	filter.id = 'nic-assigned';
	for (const [value, label] of [['', 'All adapters'], ['yes', 'Assigned'], ['no', 'Unassigned']]) filter.add(new Option(translated(label), value));
	const filterLabel = node('label', 'Show adapters', 'visually-hidden');
	filterLabel.htmlFor = filter.id;
	const profile = actionLink(translated('Profile: ') + profileLabel(state.profile), page + '/profile', 'sliders');
	profile.title = translated('Change the profile');
	const count = node('span', undefined);
	count.dataset.count = '';
	count.setAttribute('role', 'status');
	const bar = toolbar(searchBox, filterLabel, filter, toolbarFill(), count, profile);
	const wrap = tableFrame();
	const grid = el('table');
	const head = grid.createTHead().insertRow();
	for (const name of ['Adapter', 'Hardware', 'Link', 'MTU', 'Offloads']) {
		const cell = el('th', name);
		cell.scope = 'col';
		head.append(cell);
	}
	const actionsHead = el('th');
	actionsHead.scope = 'col';
	actionsHead.className = 'fs-actions-col';
	actionsHead.append(node('span', 'Actions', 'visually-hidden'));
	head.append(actionsHead);
	const body = grid.createTBody();
	wrap.append(grid);
	const empty = node('p', undefined, 'quiet');
	const pager = node('div', undefined, 'row-actions nic-pager');
	pager.setAttribute('role', 'group');
	pager.setAttribute('aria-label', translated('Adapter pages'));
	const previous = button(translated('Previous'), () => { state.page -= 1; render(); });
	const next = button(translated('Next'), () => { state.page += 1; render(); });
	const position = node('span', undefined, 'quiet');
	pager.append(previous, position, next);
	// The caption uses the same badges as the table, one line, hidden from assistive technology (every badge names its own state).
	const legend = node('p', undefined, 'form-text nic-legend');
	legend.setAttribute('aria-hidden', 'true');
	for (const [kind, label, text] of [['on', 'on', 'enabled'], ['off', 'off', 'disabled'], ['na', 'n/a', 'not supported by the adapter'],
		['on', 'custom', 'set on this adapter instead of the profile']]) {
		const item = el('span');
		const sample = chip(label, kind, label === 'custom', '');
		sample.removeAttribute('title');
		sample.querySelector('.visually-hidden')?.remove();
		item.append(sample, ' ' + translated(text));
		legend.append(item);
	}
	section.append(bar, wrap, empty, pager, legend);
	content.append(section);

	function matches(row) {
		if (state.assigned && (row.assigned ? 'yes' : 'no') !== state.assigned) return false;
		const needle = state.search.trim().toLowerCase();
		return needle === '' || [row.assignment, row.device, row.driver, row.hardware, row.mac].join(' ').toLowerCase().includes(needle);
	}

	function render() {
		const rows = state.inventory.adapters.filter(matches);
		const pages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
		state.page = Math.min(Math.max(0, state.page), pages - 1);
		body.replaceChildren();
		for (const row of rows.slice(state.page * PAGE_SIZE, (state.page + 1) * PAGE_SIZE)) body.append(adapterRow(row));
		count.textContent = rows.length === state.inventory.adapters.length
			? state.inventory.adapters.length + ' ' + translated(state.inventory.adapters.length === 1 ? 'adapter' : 'adapters')
			: translated('{shown} of {total} adapters', {shown: rows.length, total: state.inventory.adapters.length});
		wrap.hidden = rows.length === 0;
		empty.hidden = rows.length !== 0;
		empty.textContent = translated(state.inventory.adapters.length === 0 ? 'No network adapters were found.' : 'No matching adapters.');
		pager.hidden = pages === 1;
		previous.disabled = state.page === 0;
		next.disabled = state.page >= pages - 1;
		position.textContent = translated('Page {page} of {last}', {page: state.page + 1, last: pages});
	}

	function adapterRow(row) {
		const tr = el('tr');
		tr.dataset.nicId = row.id;
		const name = adapterName(row);
		const adapter = tr.insertCell();
		adapter.append(node('strong', row.assignment || 'Unassigned'), node('div', row.device, 'nic-mono quiet'));
		const hardware = tr.insertCell();
		hardware.append(row.hardware || String(row.driver ?? '').toUpperCase(), node('div', row.mac ?? '', 'nic-mono quiet'));
		const link = tr.insertCell();
		link.append(badge(row.link?.state === 'up' ? 'Up' : 'Down', row.link?.state === 'up' ? 'up' : 'down'),
			node('div', row.link?.media ? String(row.link.media).replace(/[<>\s]+/g, ' ').trim() : 'Virtual', 'quiet'));
		const mtu = tr.insertCell();
		mtu.className = 'nic-mono';
		mtu.append(row.mtu === null || row.mtu === undefined ? '-' : String(row.mtu));
		if (row.mtuCustom) {
			const tag = node('span', 'custom', 'nic-custom');
			tag.title = translated('Set on this adapter');
			mtu.append(tag);
		}
		tr.insertCell().append(offloadChips(row));
		const actions = tr.insertCell();
		const configure = button(translated('Configure'), () => openConfigure(context, row.id, configure, refresh));
		configure.setAttribute('aria-label', translated('Configure ') + name);
		configure.dataset.action = 'configure';
		const details = button(translated('Details'), () => openDetails(context, row.id, details, refresh));
		details.setAttribute('aria-label', translated('Details for ') + name);
		details.dataset.action = 'details';
		actions.append(rowActions(asIconButton(configure, 'edit'), asIconButton(details, 'view')));
		return tr;
	}

	async function refresh(focus) {
		const [inventory, saved] = await Promise.all([api.request(base, {signal}), api.request(base + '/profile', {signal})]);
		if (signal.aborted) return;
		state.inventory = inventory;
		state.profile = saved;
		profile.textContent = translated('Profile: ') + profileLabel(saved);
		render();
		if (focus) body.querySelector('tr[data-nic-id="' + focus.id + '"] [data-action="' + focus.action + '"]')?.focus();
		else search.focus();
	}

	search.addEventListener('input', () => { state.search = search.value; state.page = 0; render(); }, {signal});
	filter.addEventListener('change', () => { state.assigned = filter.value; state.page = 0; render(); }, {signal});
	render();
}

// The shared modal(); a save re-renders the list, so the opener may be gone by then: `restore` names the same row's button.
function dialogShell(context, title, opener, restore) {
	const {content, signal} = context;
	const shell = modal({className: 'nic-dialog', host: content, opener, restore, signal});
	const heading = el('h2', title);
	heading.id = 'nic-dialog-title-' + (++sequence);
	shell.labelBy(heading);
	const inner = node('div', undefined, 'nic-dialog-body');
	inner.append(node('p', 'Loading…', 'quiet'));
	inner.firstChild.setAttribute('role', 'status');
	shell.dialog.append(heading, inner);
	shell.open();
	return {dialog: shell, inner};
}

function failure(inner, dialog, error) {
	const message = node('p', error?.message ?? 'The adapter could not be loaded.', 'error');
	message.setAttribute('role', 'alert');
	const actions = node('div', undefined, 'row-actions nic-actions');
	actions.append(button(translated('Close'), () => dialog.close()));
	inner.replaceChildren(message, actions);
}

function actionRow(...items) {
	const row = node('div', undefined, 'row-actions nic-actions');
	row.append(...items);
	return row;
}

function rebootNote(receipt, text) {
	return receipt.reboot && !/reboot/i.test(text) ? text + REBOOT_NOTE : text;
}

async function openConfigure(context, id, opener, refresh) {
	const {api, signal, ops, announce} = context;
	const descriptor = ops.saveNicAdapter;
	const row = context.state.inventory.adapters.find(item => item.id === id);
	const {dialog, inner} = dialogShell(context, 'Configure ' + adapterName(row), opener,
		() => context.content.querySelector('tr[data-nic-id="' + id + '"] [data-action="configure"]'));
	const load = async () => {
		let detail;
		try { detail = await api.request(base + '/adapter/' + id, {signal}); }
		catch (error) { if (!signal.aborted) failure(inner, dialog, error); return; }
		if (signal.aborted) return;
		inner.replaceChildren(configureForm(detail, descriptor, {
			api, signal, close: () => dialog.close(), reload: load,
			saved: async receipt => {
				announce(rebootNote(receipt, receipt.message));
				dialog.close();
				await refresh({id, action: 'configure'});
			},
		}));
		inner.querySelector('select, input')?.focus();
	};
	await load();
}

function configureForm(detail, descriptor, hooks) {
	const form = el('form');
	form.setAttribute('aria-label', translated('Adapter settings'));
	const prefix = 'nic-' + detail.id + '-';
	const settingControls = {};
	const tuningControls = {};
	const supported = new Set(detail.supportedSettings ?? []);

	function row(parent, labelNode, input, name, helps = []) {
		labelNode.htmlFor = input.id;
		const cell = el('div');
		cell.append(input);
		const described = [];
		helps.forEach((text, index) => {
			const help = node('p', text, 'quiet nic-help');
			help.id = input.id + '-help' + index;
			described.push(help.id);
			cell.append(help);
		});
		const error = errorOutput(name);
		error.id = input.id + '-error';
		described.push(error.id);
		input.setAttribute('aria-describedby', described.join(' '));
		cell.append(error);
		parent.append(labelNode, cell);
	}

	const offloads = node('div', undefined, 'nic-form');
	for (const setting of Object.keys(SETTINGS)) {
		const isSupported = supported.has(setting);
		if (setting === 'ipsec' && !isSupported) continue;
		const select = el('select');
		select.id = prefix + setting;
		select.dataset.computed = 'settings.' + setting;
		select.add(new Option('Profile default (' + (isSupported ? detail.profileDefaults?.[setting] ?? 'off' : 'n/a') + ')', 'inherit'));
		if (isSupported) {
			select.add(new Option('On', 'on'));
			select.add(new Option('Off', 'off'));
		}
		select.value = isSupported ? detail.settings?.[setting] ?? 'inherit' : 'inherit';
		const helps = [];
		if (!isSupported) helps.push('Not supported by this adapter.');
		if (setting === 'checksum' && isSupported && detail.checksumGuarded) {
			helps.push('Off by default for this virtual driver: forwarding breaks with it on some hypervisors. Turn it on only after testing; other hypervisors are faster with it.');
		}
		if (setting === 'ipsec') {
			helps.push(
				'The adapter encrypts and decrypts IPsec itself. Only AES-GCM security associations are offloaded; others stay in software. Applies to tunnels that come up after saving. Experimental: not yet tested on this hardware.');
		}
		settingControls[setting] = select;
		row(offloads, el('label', translated(SETTINGS[setting])), select, 'settings.' + setting, helps);
	}
	const mtu = el('input');
	mtu.type = 'number';
	mtu.min = '576';
	mtu.max = '16384';
	mtu.id = prefix + 'mtu';
	mtu.className = 'nic-mono';
	mtu.dataset.computed = 'mtu';
	mtu.value = detail.mtuSaved === null || detail.mtuSaved === undefined ? '' : String(detail.mtuSaved);
	mtu.placeholder = String(detail.mtu ?? 1500);
	row(offloads, el('label', 'MTU'), mtu, 'mtu', [detail.jumbo
		? 'Empty uses the interface default. Jumbo frames need every device on the path to support them.'
		: 'Empty uses the interface default. This adapter does not support jumbo frames.']);
	form.append(offloads);

	const controls = Object.entries(detail.tuning?.controls ?? {});
	if (controls.length) {
		form.append(node('h3', 'Performance', 'nic-subtitle'),
			node('p', 'Driver controls this adapter offers. Empty keeps the driver default; Details shows what the profile recommends.', 'quiet'));
		const grid = node('div', undefined, 'nic-form');
		for (const [key, control] of controls) {
			const input = control.type === 'choice' ? el('select') : el('input');
			input.id = prefix + 't-' + key;
			input.dataset.computed = 'tuning.' + key;
			if (control.type === 'choice') {
				input.add(new Option('Not set (now: ' + tuningValue(control, control.current) + ')', ''));
				for (const [value, label] of Object.entries(control.choices ?? {})) input.add(new Option(label, value));
				input.value = control.saved ?? '';
			} else {
				input.type = 'number';
				input.className = 'nic-mono';
				input.min = String(control.min ?? (control.type === 'count' ? 1 : 64));
				input.max = String(control.max ?? (control.type === 'count' ? detail.tuning.cpuCount : 16384));
				input.value = control.saved ?? '';
				input.placeholder = key === 'queues' ? 'driver default (now ' + detail.tuning.rxqs + ')' : 'driver default';
			}
			const label = el('label', control.label);
			if (control.apply === 'boot') label.append(' ', badge('After reboot'));
			tuningControls[key] = input;
			row(grid, label, input, 'tuning.' + key, [control.help ?? '']);
		}
		form.append(grid);
	}
	const warning = node('p', 'Applying to an active interface can interrupt traffic for a moment, including this session if it runs over this adapter.', 'nic-warning');
	warning.setAttribute('role', 'note');
	const summary = errorOutput();
	const reload = button(translated('Reload'), () => hooks.reload());
	reload.hidden = true;
	const submit = el('button', translated('Save and apply'));
	submit.type = 'submit';
	submit.disabled = true;
	form.append(warning, summary, actionRow(reload, button(translated('Cancel'), hooks.close), submit));
	if (!descriptor) {
		for (const control of form.querySelectorAll('select, input')) control.disabled = true;
		submit.remove();
		form.append(node('p', 'Your key can view but not change these settings.', 'quiet'));
		return form;
	}
	registerForm(form, {descriptor, signal: hooks.signal, computed: {
		revision: () => detail.revision, id: () => detail.id,
		settings: () => Object.fromEntries(Object.entries(settingControls).map(([key, input]) => [key, input.value])),
		mtu: () => mtu.value.trim(),
		tuning: () => Object.fromEntries(Object.entries(tuningControls).map(([key, input]) => [key, input.value.trim()])),
	}, async execute(body) {
		try {
			const receipt = await hooks.api.request(descriptor.path, {method: descriptor.method, command: 'saveNicAdapter', body, signal: hooks.signal});
			if (!hooks.signal.aborted) await hooks.saved(receipt);
		} catch (error) {
			reload.hidden = error?.status !== 409;
			throw error;
		}
	}});
	return form;
}

async function openDetails(context, id, opener, refresh) {
	const {api, signal, ops, announce, state} = context;
	const row = state.inventory.adapters.find(item => item.id === id);
	const {dialog, inner} = dialogShell(context, adapterName(row), opener,
		() => context.content.querySelector('tr[data-nic-id="' + id + '"] [data-action="details"]'));
	const load = async () => {
		let detail;
		try { detail = await api.request(base + '/adapter/' + id, {signal}); }
		catch (error) { if (!signal.aborted) failure(inner, dialog, error); return; }
		if (signal.aborted) return;
		inner.replaceChildren(detailsView(detail, ops.applyNicRecommended, {
			api, signal, profile: profileLabel(state.profile), close: () => dialog.close(), reload: load,
			configure: () => { dialog.close(); openConfigure(context, id, opener, refresh); },
			saved: async receipt => {
				announce(rebootNote(receipt, receipt.message));
				dialog.close();
				await refresh({id, action: 'details'});
			},
		}));
	};
	await load();
}

function facts(pairs) {
	const list = node('dl', undefined, 'nic-facts');
	for (const [label, value, className] of pairs) {
		const term = el('dt', label);
		const definition = node('dd', undefined, className ?? '');
		definition.append(value);
		list.append(term, definition);
	}
	return list;
}

function detailsView(detail, descriptor, hooks) {
	const box = el('div');
	const tuning = detail.tuning ?? {};
	const capabilities = node('div', undefined, 'nic-offloads');
	for (const capability of [...(detail.capabilities ?? [])].sort((a, b) => a.name.localeCompare(b.name))) {
		const item = chip(capability.name, capability.enabled ? 'on' : 'off', false, capability.name + ': ' + translated(capability.enabled ? 'enabled' : 'supported, disabled'));
		item.classList.add('nic-cap');
		capabilities.append(item);
	}
	if (!capabilities.children.length) capabilities.append(node('span', 'None reported', 'quiet'));
	const capabilityCell = el('div');
	capabilityCell.append(capabilities, node('p', 'Highlighted capabilities are currently enabled.', 'quiet nic-help'));
	const pairs = [['Hardware', detail.hardware || String(detail.driver ?? '').toUpperCase()],
		['Driver', detail.driver, 'nic-mono'], ['MAC address', detail.mac || '-', 'nic-mono'], ['Capabilities', capabilityCell]];
	if (tuning.description || tuning.pci) {
		const device = el('span');
		device.append(tuning.description || '-');
		if (tuning.pci) device.append(' ', node('span', 'PCI ' + tuning.pci, 'nic-mono quiet'));
		pairs.push(['Device', device]);
	}
	if (Number.isInteger(tuning.rxqs) && tuning.rxqs > 0) {
		const queues = el('span');
		queues.append(tuning.rxqs + ' receive, ' + tuning.txqs + ' transmit on ' + tuning.cpuCount + ' CPUs');
		if (tuning.queueCpus?.length) queues.append(node('div', 'Receive queues run on CPU ' + tuning.queueCpus.join(', '), 'quiet'));
		pairs.push(['Queues', queues]);
	}
	box.append(facts(pairs));
	const counters = Object.entries(COUNTERS).filter(([key]) => Number.isFinite(detail.counters?.[key]));
	if (counters.length) {
		box.append(node('h3', 'Drops and errors since boot', 'nic-subtitle'),
			facts(counters.map(([key, label]) => [label, formatNumber(Number(detail.counters[key])),
				'nic-mono' + (detail.counters[key] > 0 ? ' nic-warn' : '')])));
	}
	const controls = tuning.controls ?? {};
	if (Object.keys(controls).length) {
		box.append(node('h3', 'Tuning for the ' + hooks.profile + ' profile', 'nic-subtitle'));
		const differences = detail.differences ?? [];
		if (!differences.length) {
			box.append(node('p', 'The adapter already runs with the recommended values.', 'quiet'));
		} else {
			const table = el('table');
			const head = table.createTHead().insertRow();
			for (const name of ['Setting', 'Now', 'Recommended']) {
				const cell = el('th', name);
				cell.scope = 'col';
				head.append(cell);
			}
			const body = table.createTBody();
			for (const difference of differences) {
				const control = controls[difference.setting];
				const tr = body.insertRow();
				const name = tr.insertCell();
				name.append(control?.label ?? difference.setting);
				if (control?.apply === 'boot') name.append(' ', badge('After reboot'));
				tr.insertCell().append(tuningValue(control, difference.current));
				tr.insertCell().append(tuningValue(control, difference.recommended));
			}
			const wrap = tableFrame();
			wrap.append(table);
			box.append(wrap);
			if (descriptor) box.append(applyForm(detail, descriptor, hooks));
		}
	}
	for (const hint of detail.hints ?? []) {
		const item = node('p', hint, 'nic-hint');
		item.setAttribute('role', 'note');
		box.append(item);
	}
	const configure = el('button', translated('Configure'));
	configure.type = 'button';
	configure.addEventListener('click', hooks.configure);
	box.append(actionRow(button(translated('Close'), hooks.close), configure));
	return box;
}

function applyForm(detail, descriptor, hooks) {
	const form = node('form', undefined, 'nic-apply');
	const summary = errorOutput();
	const reload = button(translated('Reload'), () => hooks.reload());
	reload.hidden = true;
	const submit = el('button', translated('Apply recommended'));
	submit.type = 'submit';
	submit.disabled = true;
	form.append(summary, actionRow(reload, submit));
	registerForm(form, {descriptor, signal: hooks.signal, computed: {revision: () => detail.revision, id: () => detail.id},
		async execute(body) {
			try {
				const receipt = await hooks.api.request(descriptor.path, {method: descriptor.method, command: 'applyNicRecommended', body, signal: hooks.signal});
				if (!hooks.signal.aborted) await hooks.saved(receipt);
			} catch (error) {
				reload.hidden = error?.status !== 409;
				throw error;
			}
		}});
	return form;
}

function profileTab(context) {
	const {content, state, ops, api, signal, announce} = context;
	const profile = state.profile;
	const descriptor = ops.saveNicProfile;
	const form = el('form');
	form.setAttribute('aria-label', translated('NIC profile'));
	const first = el('section');
	first.append(el('h2', translated('Default profile')),
		node('p', 'Every adapter setting left at "Profile default" follows this profile. Settings the adapter does not support are never applied.', 'quiet'));
	const cards = node('div', undefined, 'nic-profiles');
	cards.setAttribute('role', 'radiogroup');
	cards.setAttribute('aria-label', translated('Default profile'));
	for (const item of profile.profiles) {
		const card = node('label', undefined, 'nic-profile-card');
		const radio = el('input');
		radio.type = 'radio';
		radio.name = 'profile';
		radio.value = item.id;
		radio.checked = item.id === profile.profile;
		const name = node('span', item.label, 'nic-profile-name');
		if (item.id === 'firewall') name.append(' ', badge('Recommended'));
		const chips = node('span', undefined, 'nic-offloads');
		for (const setting of ['checksum', 'tso', 'lro', 'vlan']) {
			const on = item.offloads?.[setting] === 'on';
			chips.append(chip(SHORT[setting], on ? 'on' : 'off', false, translated(SETTINGS[setting]) + ': ' + translated(on ? 'on' : 'off')));
		}
		card.append(radio, name, node('span', item.help, 'nic-profile-help'), chips);
		cards.append(card);
	}
	first.append(cards);
	let checksum = null;
	if (profile.checksumDefaultOff) {
		checksum = el('input');
		checksum.type = 'checkbox';
		toSwitch(checksum);
		checksum.id = 'nic-checksum-default';
		checksum.checked = true;
		checksum.dataset.computed = 'checksumDefaultOff';
		const box = node('div', undefined, 'nic-check');
		const label = el('label', translated('Keep checksum offload off on every adapter'));
		label.htmlFor = checksum.id;
		box.append(
			checksum, label,
			node(
			'p',
			'Carried over from an imported configuration that disabled hardware checksum offload. Clear it to let the profile decide; an adapter setting still wins.',
			'quiet nic-help'));
		first.append(box);
	}
	const virtual = el('section');
	virtual.append(el('h2', translated('Virtual adapters')));
	const altq = el('input');
	altq.type = 'checkbox';
	toSwitch(altq);
	altq.id = 'nic-altq';
	altq.checked = profile.hnAltq === true;
	altq.dataset.computed = 'hnAltq';
	const altqBox = node('div', undefined, 'nic-check');
	const altqLabel = el('label', translated('Enable ALTQ traffic shaping on vtnet and hn adapters'));
	altqLabel.htmlFor = altq.id;
	altqBox.append(altq, altqLabel, node('p', 'Applies to the whole driver and turns off multiqueue. Takes effect after a reboot.', 'quiet nic-help'));
	virtual.append(
		altqBox,
		node(
		'p',
		'Hardware offloads change what packet capture tools see. Use the Packet Capture profile while validating traffic, and only raise the MTU when every device on the path supports jumbo frames.',
		'quiet'));
	const summary = errorOutput();
	const profileError = errorOutput('profile');
	const submit = el('button', translated('Save and apply'));
	submit.type = 'submit';
	submit.disabled = true;
	const reload = button(translated('Reload'), () => { content.querySelector('[data-pill-tabs] a[aria-current]')?.click(); });
	reload.hidden = true;
	form.append(first, profileError, virtual, summary, actionRow(reload, submit));
	content.append(form);
	if (!descriptor) {
		for (const control of form.querySelectorAll('input')) control.disabled = true;
		submit.remove();
		form.append(node('p', 'Your key can view but not change the profile.', 'quiet'));
		return;
	}
	registerForm(form, {descriptor, signal, computed: {revision: () => profile.revision,
		checksumDefaultOff: () => checksum ? checksum.checked : profile.checksumDefaultOff === true, hnAltq: () => altq.checked},
		confirmation: () => 'Apply the profile to every adapter that inherits it? Active interfaces can drop traffic for a moment.'
			+ (altq.checked !== (profile.hnAltq === true) ? ' The ALTQ change takes effect after a reboot.' : ''),
		async execute(body) {
			try {
				const receipt = await api.request(descriptor.path, {method: descriptor.method, command: 'saveNicProfile', body, signal});
				if (signal.aborted) return;
				announce(rebootNote(receipt, receipt.message));
				const [inventory, saved] = await Promise.all([api.request(base, {signal}), api.request(base + '/profile', {signal})]);
				if (signal.aborted) return;
				state.inventory = inventory;
				state.profile = saved;
				form.remove();
				profileTab(context);
				content.querySelector('.nic-profile-card input:checked')?.focus();
			} catch (error) {
				reload.hidden = error?.status !== 409;
				throw error;
			}
		}});
}
