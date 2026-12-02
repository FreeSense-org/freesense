/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > Boot Environments. The ZFS boot environments of this system: where each is active, create (a clone of the running
// environment or of another one), rename, activate for every boot or the next boot only, and destroy. The running environment
// and any environment a later boot uses cannot be destroyed. A system without a ZFS root shows an explanatory empty state.
import {registerForm} from '../shared/commands.js';
import {message} from '../shared/language.js';
import {settingsForm} from '../shared/settings-form.js';
import {addButton, asIconButton, badge, countLabel, el, emptyState, errorOutput, hint, iconButton, labeled, modal, pager, rowActions, toolbar, toolbarFill, formCancel} from '../shared/ui.js';
import {table} from '../shared/page-parts.js';

const pageSize = 25;
let serial = 0;

const field = (root, name) => root.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');
const pad = value => String(value).padStart(2, '0');

function actionForm(row, descriptor, command, computed, label, icon, confirmation, api, signal, refresh, done, kind = 'secondary') {
	const form = el('form');
	const submit = el('button', label);
	submit.type = 'submit';
	submit.setAttribute('aria-label', label + ' ' + row.name);
	asIconButton(submit, icon, kind);
	form.append(submit, errorOutput());
	registerForm(form, {descriptor, signal, computed, confirmation: () => confirmation,
		async execute(body) {
			await api.request(descriptor.path, {method: descriptor.method, command, body, signal});
			if (!signal.aborted) await refresh(done);
		}});
	return form;
}

function openEditor(content, {operation, descriptor, values, title, saved, source}, api, signal, refresh) {
	const editor = modal({host: content, signal});
	const dialog = editor.dialog;
	content.append(dialog);
	let shown = descriptor;
	if (source) {
		shown = {...descriptor, fields: {...descriptor.fields, source: {type: 'enum', required: true, label: descriptor.fields.source.label, choices: ['', ...source]}},
			choiceLabels: {source: {'': message('Running environment')}}};
	}
	settingsForm(dialog, {operation, descriptor: shown, values, title, submit: message('Save'), api, signal,
		saved: async receipt => {
			editor.close();
			await refresh(receipt.message ?? saved);
		}});
	const form = dialog.querySelector('form');
	const heading = dialog.querySelector('h2');
	heading.id = 'be-dialog-' + (++serial);
	editor.labelBy(heading);
	const name = field(form, 'name');
	if (operation !== 'createBootEnvironment') {
		name.type = 'hidden';
		name.closest('[data-field]').hidden = true;
	}
	const target = field(form, operation === 'renameBootEnvironment' ? 'newName' : operation === 'describeBootEnvironment' ? 'description' : 'name');
	if (operation !== 'describeBootEnvironment') target.closest('[data-field]').after(hint(message('Letters, digits, ".", "_" and "-"; up to 64 characters.')));
	formCancel(form, () => editor.close(), message('Cancel'));
	editor.open(target);
}

function stateBadges(row) {
	const items = [];
	if (row.activeNow) items.push(badge(message('Running'), 'pass'));
	if (row.activeReboot) items.push(badge(message('At reboot'), 'info'));
	if (row.activeOnce) items.push(badge(message('Next boot only'), 'warn'));
	if (row.locked) items.push(badge(message('Older release'), 'warn'));
	const cell = el('div');
	cell.append(...(items.length ? items : ['-']));
	return cell;
}

const healthTones = {healthy: ['Healthy', 'pass'], ok: ['Healthy', 'pass'], pending: ['Pending', 'warn'], preparing: ['Preparing', 'info'],
	failed: ['Failed', 'block'], unhealthy: ['Failed', 'block'], manual: ['Manual', 'neutral']};

// The 1.2 health badge: healthy, pending (first boot not confirmed yet), failed; "-" when the environment carries no health.
function healthBadge(row) {
	if (!row.health) return '-';
	const [label, tone] = healthTones[row.health] ?? [row.health, 'neutral'];
	return badge(message(label), tone);
}

function listing(content, state, operations, api, signal, refresh) {
	const names = state.environments.map(row => row.name);
	const toolbarNode = toolbar();
	const search = labeled(toolbarNode, message('Search boot environments'), el('input'));
	search.type = 'search';
	search.placeholder = message('Search boot environments') + '…';
	const count = countLabel(message('boot environment'), message('boot environments'));
	toolbarNode.append(count, toolbarFill());
	const edit = (operation, row, title, values, extra = {}) => openEditor(content, {operation, descriptor: operations[operation], title, values, ...extra}, api, signal, refresh);
	if (operations.createBootEnvironment) {
		toolbarNode.append(addButton(message('Create'), () => edit('createBootEnvironment', null, message('Create boot environment'), {name: '', source: ''}, {source: names}), ''));
	}
	const results = el('div');
	const pages = el('div');
	content.append(toolbarNode, results, pages);
	let page = 1;
	function display() {
		const term = search.value.toLowerCase().trim();
		const rows = state.environments.filter(row => !term || [row.name, row.nickname ?? '', row.mountpoint ?? '', row.health ?? '',
			row.version ?? '', row.description ?? ''].some(text => text.toLowerCase().includes(term)));
		const last = Math.max(1, Math.ceil(rows.length / pageSize));
		page = Math.min(page, last);
		count.update(rows.length);
		const shown = rows.slice((page - 1) * pageSize, page * pageSize).map(row => {
			const name = el('div');
			name.append(row.name);
			if (row.nickname) name.append(hint(row.nickname));
			if (row.description) name.append(hint(row.description));
			const actions = rowActions();
			if (operations.activateBootEnvironment) {
				const activate = (mode, label, icon, text, done) => actionForm(row, operations.activateBootEnvironment, 'activateBootEnvironment',
					{name: () => row.name, mode: () => mode}, message(label), icon, text, api, signal, refresh, done);
				// 1.2 one-way rule: an environment holding an older release cannot be activated (the server refuses it too).
				if (!row.locked && (!row.activeReboot || row.activeOnce)) {
					actions.append(activate('next', 'Activate', 'check', message('Use {name} from the next boot on?', {name: row.name}),
						message('The boot environment is used from the next boot on.')));
				}
				if (!row.locked && !row.activeNow && !row.activeOnce) {
					actions.append(activate('once', 'Activate once', 'play', message('Use {name} for the next boot only?', {name: row.name}),
						message('The boot environment is used for the next boot only.')));
				}
				if (row.activeOnce) {
					actions.append(activate('cancel-once', 'Cancel one-time boot', 'close',
						message('Stop using {name} for the next boot?', {name: row.name}), message('The one-time boot setting was removed.')));
				}
				// 1.2 "Activate once and reboot": the one-time activation, then the restart command of System Update (its own grant).
				if (!row.locked && !row.activeNow && operations.rebootSystem) {
					const form = el('form'), submit = el('button', message('Activate once and reboot'));
					submit.type = 'submit';
					submit.setAttribute('aria-label', message('Activate once and reboot') + ' ' + row.name);
					asIconButton(submit, 'power', 'danger');
					form.append(submit, errorOutput());
					registerForm(form, {descriptor: operations.activateBootEnvironment, signal, computed: {name: () => row.name, mode: () => 'once'},
						confirmation: () => message('Reboot into boot environment {name} now? The firewall restarts and is unreachable until it is back up.', {name: row.name}),
						async execute(body) {
							const activateOnce = operations.activateBootEnvironment;
							await api.request(activateOnce.path, {method: activateOnce.method, command: 'activateBootEnvironment', body, signal});
							await api.request(operations.rebootSystem.path, {method: operations.rebootSystem.method, command: 'rebootSystem', body: {}, signal});
							if (!signal.aborted) await refresh(message('The appliance is restarting.'));
						}});
					actions.append(form);
				}
			}
			if (operations.renameBootEnvironment && row.canRename) {
				const rename = iconButton('edit', message('Rename') + ' ' + row.name,
					() => edit('renameBootEnvironment', row, message('Rename {name}', {name: row.name}), {name: row.name, newName: row.name}));
				actions.append(rename);
			}
			if (operations.describeBootEnvironment) {
				actions.append(iconButton('info', message('Edit description') + ' ' + row.name, () => edit('describeBootEnvironment', row,
					message('Edit {name}', {name: row.name}), {name: row.name, description: row.description ?? ''})));
			}
			if (operations.createBootEnvironment) {
				actions.append(iconButton('copy', message('Clone') + ' ' + row.name, () => edit('createBootEnvironment', row, message('Clone {name}', {name: row.name}),
					{name: row.name + '-copy', source: row.name}, {source: names})));
			}
			if (operations.destroyBootEnvironment && row.canDestroy) {
				actions.append(actionForm(row, operations.destroyBootEnvironment, 'destroyBootEnvironment', {name: () => row.name}, message('Delete'), 'delete',
					message('Destroy the boot environment {name}? Its data cannot be recovered.', {name: row.name}), api, signal, refresh, message('Boot environment destroyed.'), 'danger'));
			}
			const created = row.createdAt === null ? row.created : new Date(row.createdAt * 1000);
			const createdText = typeof created === 'string' ? created : created.getFullYear() + '-' + pad(created.getMonth() + 1) + '-' + pad(
				created.getDate()) + ' ' + pad(created.getHours()) + ':' + pad(created.getMinutes());
			return [name, stateBadges(row), healthBadge(row), row.version ?? '-', createdText, row.space, actions];
		});
		results.replaceChildren(table([message('Name'), message('State'), message('Health'), message('Version'), message('Created'), message('Space'), 'Actions'], shown,
			{sortable: [0, 3, 4, 5], numeric: [5], empty: state.environments.length ? message('No matching boot environments.') : message('No boot environments yet.'),
			emptyDetail: state.environments.length ? undefined : message('Create one before a risky change so you can return to this state.')}));
		pages.replaceChildren(pager(page, last, target => { page = target; display(); }));
	}
	search.addEventListener('input', () => { page = 1; display(); });
	display();
}

async function bootEnvironmentsPage(content, api, signal, refresh) {
	const [state, registry] = await Promise.all([api.request('/api/v1/system/boot-environments', {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	if (!state.available) {
		content.append(emptyState(message('Boot environments need ZFS'),
			message('This system does not run from a ZFS root, so it has no boot environments. Install FreeSense on ZFS to use them.')));
		return;
	}
	const operations = registry.operations;
	listing(content, state, operations, api, signal, refresh);
	content.append(hint(message('Activate sets the environment for every boot. Activate once uses it for the next boot only and then returns to the current one.')));
}

export async function render(ctx) {
	await bootEnvironmentsPage(ctx.target, ctx.api, ctx.signal, text => ctx.reload(text));
}
