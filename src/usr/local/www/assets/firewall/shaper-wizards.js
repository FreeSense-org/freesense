/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Firewall > Traffic Shaper > Wizards (1.2 "Multiple LAN/WAN" and "Dedicated links"): the same questions in the same order, one
// step at a time, with a review before the queues and rules are written.
import {registerForm} from '../shared/commands.js';
import {message as t} from '../shared/language.js';
import {actionLink, button, card, control, el, emptyState, errorOutput, hint, inputGroup, labeled, panel, tableWrap} from '../shared/ui.js';
import {checkInput, head, load, numberInput, selectInput, textInput, writeQuery} from './shaper-common.js';

const PAGE = '/firewall/shaper/wizards';
const WIZARDS = {
	multi: ['Multiple LAN/WAN', 'For most networks. Shapes traffic between any number of WAN and LAN connections that share their bandwidth.'],
	dedicated: ['Dedicated links', 'For WAN and LAN pairs that each have their own bandwidth, such as a link dedicated to one site or customer.'],
};
const STEPS = ['Connections', 'Interfaces', 'Voice over IP', 'Penalty Box', 'Peer to Peer', 'Network Games', 'Other Applications', 'Review'];
const SCHEDULERS = ['PRIQ', 'HFSC', 'CBQ'];
const RATE_UNITS = [['Kb', 'Kbit/s'], ['Mb', 'Mbit/s'], ['Gb', 'Gbit/s']];
const FIELDS = ['revision', 'type', 'links', 'locals', 'voip_enable', 'voip_provider', 'voip_address', 'voip_uploads', 'voip_downloads',
	'penalty_enable', 'penalty_address', 'penalty_bandwidth', 'p2p_enable', 'p2p_catchall', 'p2p_bandwidth', 'p2p', 'games_enable', 'games',
	'others_enable', 'others_high', 'others_low'];
// Which step shows the problem the server names.
const ERROR_STEP = {links: 1, locals: 1, voip_provider: 2, voip_address: 2, voip_uploads: 2, voip_downloads: 2, penalty_bandwidth: 3,
	penalty_address: 3, p2p_bandwidth: 4, p2p: 4, games: 5, others_high: 6, others_low: 6};

// A control that writes what is typed straight into the answers.
function bound(container, label, input, object, key, help) {
	const read = () => { object[key] = input.type === 'checkbox' ? input.checked : input.value; };
	input.addEventListener('input', read);
	input.addEventListener('change', read);
	labeled(container, label, input);
	if (help) {
		const line = el('p', help);
		line.className = 'form-text';
		input.closest('[data-field]').append(line);
	}
	read();
	return input;
}

// A rate and its unit in one row.
function rateRow(container, label, object, key, unitKey, min = 1, fallback = 'Mb') {
	const number = bound(container, label, numberInput(object[key], min, undefined, 'any'), object, key);
	const unit = selectInput(RATE_UNITS.map(([value, name]) => [value, t(name)]), object[unitKey] || fallback);
	unit.setAttribute('aria-label', label + ' ' + t('Unit'));
	const read = () => { object[unitKey] = unit.value; };
	unit.addEventListener('change', read);
	read();
	const group = inputGroup();
	number.replaceWith(group);
	group.append(number, control(unit));
}

function interfacePicker(container, label, choices, object, key, fallback) {
	const select = selectInput(choices.map(entry => [entry.role, entry.name]), object[key] ?? (choices[fallback] ?? choices[0])?.role);
	return bound(container, label, select, object, key);
}

function wizard(ctx, view, type) {
	const {target, api, signal} = ctx;
	const {data} = view;
	const descriptor = view.operations.runShaperWizard;
	const usable = data.interfaces.filter(entry => entry.capable);
	const wans = usable.filter(entry => entry.wan);
	const lans = usable.filter(entry => !entry.wan);
	const multi = type === 'multi';
	const state = {links_count: String(multi ? Math.max(1, wans.length) : Math.max(1, Math.min(wans.length, lans.length))),
		locals_count: String(Math.max(1, lans.length)), links: [], locals: [], voip: {provider: 'Generic', address: ''}, voip_uploads: [],
		voip_downloads: [], penalty: {}, p2p_options: {}, p2p: new Set(), games: new Set(), others: new Map(), enable: {}};
	let step = 0;

	target.replaceChildren();
	const heading = el('h2', t(WIZARDS[type][0]));
	heading.className = 'h5 mb-3';
	const stepper = el('ol');
	stepper.dataset.stepper = '';
	const form = el('form');
	const content = el('div');
	const back = button(t('Back'), () => go(step - 1));
	const next = button(t('Next'), () => { if (valid()) go(step + 1); }, '');
	const finish = el('button', t('Finish'));
	finish.type = 'submit';
	const cancel = button(t('Cancel'), () => ctx.navigate(PAGE));
	const problem = errorOutput();
	problem.removeAttribute('data-form-error');
	const bar = el('div');
	bar.dataset.formActions = '';
	bar.className = 'd-flex flex-wrap justify-content-end gap-3 mt-7';
	bar.append(cancel, back, next, finish);
	const errors = el('div');
	for (const name of FIELDS) errors.append(errorOutput(name));
	form.append(content, problem, errors, errorOutput(), bar);
	target.append(heading, stepper, form);

	const grow = (list, length, make) => {
		list.length = length;
		for (let index = 0; index < length; index++) list[index] ??= make(index);
	};
	const need = () => (multi ? Math.min(wans.length || lans.length, 16) : Math.min(wans.length, lans.length, 16));
	const valid = () => {
		problem.textContent = '';
		if (step === 0) {
			const links = Number(state.links_count), locals = Number(state.locals_count);
			if (!(links >= 1 && links <= need())) problem.textContent = t('The number of connections is greater than the number of ALTQ-capable assigned interfaces, or below 1.');
			else if (multi && !(locals >= 1 && locals <= Math.min(lans.length, 16))) problem.textContent = t('Enter the number of local connections, at least 1.');
		}
		if (step === 1) {
			const roles = multi ? [...state.links.map(link => link.interface), ...state.locals.map(local => local.interface)]
				: state.links.flatMap(link => [link.interface, link.local]);
			if (new Set(roles).size !== roles.length) problem.textContent = t('The same interface cannot be selected twice.');
			else if (state.links.some(link => !(Number(link.upload) >= 1 && Number(link.download) >= 1))) {
				problem.textContent = t('Enter the upload and download bandwidth of every connection (at least 1).');
			}
		}
		return !problem.textContent;
	};

	const draw = () => {
		content.replaceChildren();
		const box = panel(t(STEPS[step]), false, {icon: step === 7 ? 'check' : 'shaper'});
		// The interfaces step has a panel per connection instead.
		if (step !== 1) content.append(box);
		const connection = title => {
			const part = panel(title, false, {icon: 'network'});
			content.append(part);
			return part;
		};
		const enable = (key, label) => {
			const input = bound(box, t(label), checkInput(state.enable[key]), state.enable, key);
			const inner = el('div');
			inner.dataset.enabled = '';
			const show = () => { inner.hidden = !input.checked; };
			input.addEventListener('change', show);
			show();
			box.append(inner);
			return inner;
		};
		if (step === 0) {
			bound(box, t('Number of WAN type connections'), numberInput(state.links_count, 1, 16), state, 'links_count',
				t('Connections with a gateway on their interface, or a dynamic address.'));
			if (multi) {
				bound(box, t('Number of local connections'), numberInput(state.locals_count, 1, 16), state, 'locals_count',
					t('Local connections have no gateway on their interface.'));
			}
		} else if (step === 1) {
			grow(state.links, Number(state.links_count), () => ({}));
			if (multi) {
				grow(state.locals, Number(state.locals_count), () => ({}));
				state.locals.forEach((local, index) => {
					const box = connection(t('Local connection {number}', {number: index + 1}));
					interfacePicker(box, t('LAN {number} interface', {number: index + 1}), lans, local, 'interface', index);
					bound(box, t('LAN {number} scheduler', {number: index + 1}), selectInput(SCHEDULERS.map(name => [name, name]), local.scheduler ?? 'HFSC'), local, 'scheduler');
				});
			}
			state.links.forEach((link, index) => {
				const number = index + 1;
				const box = connection(t(multi ? 'WAN connection {number}' : 'Connection {number}', {number}));
				if (!multi) {
					interfacePicker(box, t('Local interface {number}', {number}), lans, link, 'local', index);
					bound(box, t('Local interface {number} scheduler', {number}), selectInput(SCHEDULERS.map(name => [name, name]), link.localscheduler ?? 'HFSC'), link, 'localscheduler');
				}
				interfacePicker(box, t('WAN {number} interface', {number}), wans.length ? wans : usable, link, 'interface', index);
				bound(box, t('WAN {number} scheduler', {number}), selectInput(SCHEDULERS.map(name => [name, name]), link.scheduler ?? 'HFSC'), link, 'scheduler');
				rateRow(box, t('WAN {number} upload', {number}), link, 'upload', 'uploadunit');
				rateRow(box, t('WAN {number} download', {number}), link, 'download', 'downloadunit');
			});
		} else if (step === 2) {
			const inner = enable('voip', 'Prioritize Voice over IP traffic.');
			bound(inner, t('Provider'), selectInput([['Generic', t('Generic (lowdelay)')], ...data.applications.voip.map(name => [name, name])], state.voip.provider),
				state.voip, 'provider', t('Choose Generic if the provider is not listed.'));
			bound(inner, t('Upstream SIP Server'), textInput(state.voip.address, 128), state.voip, 'address',
				t('Optional address or alias of the remote PBX or SIP trunk; it overrides the provider.'));
			const rates = (list, count, label) => {
				grow(list, count, () => ({unit: 'Kb'}));
				list.forEach((row, index) => rateRow(inner, t(label, {number: index + 1}), row, 'bandwidth', 'unit', 0, 'Kb'));
			};
			rates(state.voip_uploads, state.links.length, 'VoIP upload rate, connection {number}');
			rates(state.voip_downloads, multi ? state.locals.length : state.links.length, 'VoIP download rate, local {number}');
			inner.append(hint(t('A PRIQ interface needs no rate.')));
		} else if (step === 3) {
			const inner = enable('penalty', 'Lower the priority of traffic from an address or alias.');
			bound(inner, t('Address'), textInput(state.penalty.address, 128), state.penalty, 'address', t('IP address or alias of the computers to penalize.'));
			bound(inner, t('Bandwidth (%)'), numberInput(state.penalty.bandwidth, 2, 15, 'any'), state.penalty, 'bandwidth', t('Between 2 and 15 percent.'));
		} else if (step === 4) {
			const inner = enable('p2p', 'Lower the priority of peer to peer traffic.');
			const catchall = bound(inner, t('p2p Catch all'), checkInput(state.p2p_options.catchall), state.p2p_options, 'catchall',
				t('Everything not otherwise classified is treated as peer to peer.'));
			bound(inner, t('Catch all bandwidth (%)'), numberInput(state.p2p_options.bandwidth, 2, 15, 'any'), state.p2p_options, 'bandwidth',
				t('Between 2 and 15 percent.'));
			const show = () => {
				const row = catchall.closest('[data-field]').nextElementSibling;
				row.hidden = !catchall.checked;
			};
			catchall.addEventListener('change', show);
			show();
			checkList(inner, data.applications.p2p, state.p2p);
		} else if (step === 5) {
			checkList(enable('games', 'Raise the priority of network games.'), data.applications.games, state.games);
		} else if (step === 6) {
			const inner = enable('others', 'Raise or lower other applications.');
			for (const [section, apps] of Object.entries(data.applications.others)) {
				const group = panel(t(section), true, {icon: 'sliders'});
				for (const [key, label] of Object.entries(apps)) {
					const select = selectInput([['D', t('Default priority')], ['H', t('Higher priority')], ['L', t('Lower priority')]], state.others.get(key) ?? 'D');
					select.addEventListener('change', () => state.others.set(key, select.value));
					labeled(group, label, select);
				}
				inner.append(group);
			}
		} else {
			const grid = el('table');
			head(grid, ['Setting', 'Value']);
			const rows = grid.createTBody();
			const name = role => data.interfaces.find(entry => entry.role === role)?.name ?? role;
			const add = (label, value) => {
				const line = rows.insertRow();
				line.insertCell().textContent = label;
				line.insertCell().textContent = value;
			};
			state.links.forEach((link, index) => add(t('Connection {number}', {number: index + 1}), name(link.interface) + ' (' + link.scheduler + '), '
				+ t('up {upload}, down {download}', {upload: link.upload + ' ' + link.uploadunit + 'it/s', download: link.download + ' ' + link.downloadunit + 'it/s'})
				+ (multi ? '' : ', ' + name(link.local) + ' (' + link.localscheduler + ')')));
			if (multi) add(t('Local interfaces'), state.locals.map(local => name(local.interface) + ' (' + local.scheduler + ')').join(', '));
			for (const [key, label] of [['voip', 'Voice over IP'], ['penalty', 'Penalty Box'], ['p2p', 'Peer to Peer'], ['games', 'Network Games'],
				['others', 'Other Applications']]) {
				add(t(label), t(state.enable[key] ? 'Enabled' : 'Disabled'));
			}
			box.append(tableWrap(grid), hint(t('Finishing replaces the current shaper queues and the rules of earlier wizard runs. Apply Changes loads them.')));
		}
	};
	const go = index => {
		step = Math.max(0, Math.min(STEPS.length - 1, index));
		problem.textContent = '';
		stepper.replaceChildren(...STEPS.map((label, at) => {
			const item = el('li', t(label));
			item.dataset.state = at === step ? 'current' : at < step ? 'done' : '';
			if (at === step) item.setAttribute('aria-current', 'step');
			return item;
		}));
		back.disabled = step === 0;
		next.hidden = step === STEPS.length - 1;
		finish.hidden = step !== STEPS.length - 1;
		draw();
	};

	const rateRecords = list => list.map(row => ({...(row.bandwidth ? {bandwidth: row.bandwidth} : {}), unit: row.unit}));
	const chosen = priority => [...state.others].filter(([, value]) => value === priority).map(([key]) => key);
	const optional = value => value ? value : undefined;
	const computed = {revision: () => data.revision, type: () => type,
		links: () => state.links.map(link => Object.fromEntries(Object.entries(link).filter(([key]) => !multi ? true : !key.startsWith('local')))),
		locals: () => multi ? state.locals.map(local => ({...local})) : [],
		voip_enable: () => Boolean(state.enable.voip), voip_provider: () => state.voip.provider, voip_address: () => optional(state.voip.address),
		voip_uploads: () => rateRecords(state.voip_uploads), voip_downloads: () => rateRecords(state.voip_downloads),
		penalty_enable: () => Boolean(state.enable.penalty), penalty_address: () => optional(state.penalty.address),
		penalty_bandwidth: () => optional(state.penalty.bandwidth),
		p2p_enable: () => Boolean(state.enable.p2p), p2p_catchall: () => Boolean(state.p2p_options.catchall),
		p2p_bandwidth: () => optional(state.p2p_options.bandwidth), p2p: () => [...state.p2p],
		games_enable: () => Boolean(state.enable.games), games: () => [...state.games],
		others_enable: () => Boolean(state.enable.others), others_high: () => chosen('H'), others_low: () => chosen('L')};
	registerForm(form, {descriptor, signal, computed, async execute(values) {
		try {
			await api.request(descriptor.path, {method: descriptor.method, command: 'runShaperWizard', body: values, signal});
		} catch (error) {
			const target = ERROR_STEP[Object.keys(error.fields ?? {})[0]];
			if (target !== undefined) {
				go(target);
				problem.textContent = Object.values(error.fields)[0];
				return;
			}
			throw error;
		}
		if (!signal.aborted) await ctx.navigate('/firewall/shaper', t('The wizard created the queues. Apply the changes to load them.'));
	}});
	go(0);
}

// The 1.2 checkboxes of one step, grouped under their headings, with "all" and "none".
function checkList(container, sections, chosen) {
	for (const [section, apps] of Object.entries(sections)) {
		const group = el('fieldset');
		group.className = 'mb-7';
		const title = el('legend', t(section));
		title.className = 'fs-md';
		group.append(title);
		const boxes = el('div');
		boxes.className = 'd-flex flex-wrap gap-5';
		const inputs = [];
		for (const [key, label] of Object.entries(apps)) {
			const input = checkInput(chosen.has(key));
			input.addEventListener('change', () => input.checked ? chosen.add(key) : chosen.delete(key));
			const item = el('label');
			item.className = 'd-inline-flex align-items-center gap-3 col-5 md:col-3 xl:col-2';
			item.append(control(input), label);
			boxes.append(item);
			inputs.push(input);
		}
		const all = checked => inputs.forEach(input => {
			input.checked = checked;
			input.dispatchEvent(new Event('change'));
		});
		const tools = el('div');
		tools.className = 'd-flex gap-3 mb-3';
		tools.append(button(t('Select all'), () => all(true)), button(t('Select none'), () => all(false)));
		const body = el('div');
		body.className = 'px-5';
		body.append(tools, boxes);
		group.append(body);
		container.append(group);
	}
}

export async function render(ctx) {
	const view = await load(ctx, PAGE);
	if (!view) return;
	const {target, signal} = ctx;
	const usable = view.data.interfaces.filter(entry => entry.capable);
	if (!usable.length) {
		target.append(emptyState(t('No interface can use ALTQ traffic shaping.'),
			t('The wizards build ALTQ queues, and none of the assigned interfaces has a driver that supports them. Limiters work on every interface.'),
			actionLink(t('Use limiters'), '/firewall/shaper/limiters', 'gauge')));
		return;
	}
	const wanted = new URLSearchParams(location.search).get('wizard');
	if (view.operations.runShaperWizard && Object.hasOwn(WIZARDS, wanted ?? '')) {
		wizard(ctx, view, wanted);
		return;
	}
	const grid = el('div');
	grid.className = 'row g-7 mb-5';
	for (const [type, [title, description]] of Object.entries(WIZARDS)) {
		const column = el('div');
		column.className = 'col-12 lg:col-6';
		const box = card(t(title), {icon: 'shaper'});
		box.classList.add('h-100');
		const lead = el('p', t(description));
		lead.className = 'mb-5';
		box.append(lead);
		if (view.operations.runShaperWizard) {
			const start = button(t('Start wizard'), () => {
				writeQuery({wizard: type});
				wizard(ctx, view, type);
			}, '');
			start.setAttribute('aria-label', t('Start wizard') + ': ' + t(title));
			box.append(start);
		}
		column.append(box);
		grid.append(column);
	}
	target.append(grid, hint(t('Finishing a wizard replaces the current shaper queues and adds firewall rules for the chosen applications.')));
	signal.throwIfAborted();
}
