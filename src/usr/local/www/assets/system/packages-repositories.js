/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > Package Manager > Repositories. The repositories FreeSense ships (read-only), the optional FreeBSD repository and up to five
// custom repositories. A custom repository needs an https address and a way to verify it (the SHA-256 fingerprint of its key or the
// public key itself); an unsigned one needs an explicit acknowledgement. Priorities are computed from the order: FreeSense always
// wins, whatever the versions are.
import {message} from '../shared/language.js';
import {settingsForm} from '../shared/settings-form.js';
import {addButton, badge, banner, countLabel, el, helpNote, hint, iconButton, iconLink, modal, rowActions, toolbar, toolbarFill, formCancel} from '../shared/ui.js';
import {table} from '../shared/page-parts.js';
import {actionForm, base, field, runningNotice} from './packages-common.js';

let serial = 0;

function verification(row) {
	if (row.signed === false || row.signatureType === 'none') return badge(message('Unsigned'), 'warn');
	const item = badge(row.signatureType === 'pubkey' ? message('Public key') : row.signatureType === 'fingerprints' ? message('Fingerprint') : message('Signed'), 'pass');
	if (row.fingerprint) item.title = message('Key fingerprint (SHA-256): {fingerprint}', {fingerprint: row.fingerprint});
	return item;
}

function keyEditor(holder) {
	return (value, spec) => {
		const group = el('label');
		const area = el('textarea');
		area.rows = 4;
		area.spellcheck = false;
		area.autocomplete = 'off';
		group.append(message(spec.label), area);
		holder.group = group;
		return {group, read: () => area.value};
	};
}

function openEditor(content, {descriptor, values, title}, api, signal, refresh) {
	const editor = modal({host: content, signal});
	const dialog = editor.dialog;
	content.append(dialog);
	const holder = {};
	const shown = {...descriptor, choiceLabels: {signature_type: {fingerprints: message('A fingerprint of the repository key (recommended)'),
		pubkey: message('The repository public key'), none: message('Nothing: unsigned')}}};
	settingsForm(dialog, {operation: 'savePackageRepository', descriptor: shown, values, title, submit: message('Save'), api, signal,
		alwaysSubmit: ['id', 'enable', 'descr', 'key', 'ack_unsigned'], fieldEditors: {byName: {key: keyEditor(holder)}},
		saved: async receipt => {
			editor.close();
			await refresh(receipt.message);
		}});
	const form = dialog.querySelector('form');
	const heading = dialog.querySelector('h2');
	heading.id = 'repository-dialog-' + (++serial);
	editor.labelBy(heading);
	const id = field(form, 'id');
	if (id) { id.type = 'hidden'; id.closest('[data-field]').hidden = true; }
	const type = field(form, 'signature_type');
	const acknowledge = field(form, 'ack_unsigned').closest('[data-field]');
	acknowledge.append(hint(message('I understand an unsigned repository cannot be verified: anyone who can alter it, or the connection to it, can install code on this firewall.')));
	const key = holder.group;
	key.append(helpNote(message('Fingerprint: 64 hexadecimal digits (SHA-256 of the public key). Public key: a PEM "BEGIN PUBLIC KEY" block. Leave blank to keep the stored key.')));
	const sync = () => {
		key.hidden = type.value === 'none';
		acknowledge.hidden = type.value !== 'none';
	};
	type.addEventListener('change', sync);
	sync();
	formCancel(form, () => editor.close(), message('Cancel'));
	editor.open(field(form, 'name'));
}

export async function render(ctx) {
	const {target: content, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request('/api/v1' + base + '/repositories', {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const operations = registry.operations;
	const refresh = text => ctx.reload(text);
	const notice = runningNotice(state.job);
	if (notice) content.append(notice);
	content.append(
		banner(
		message(
		'Custom repositories are third-party software sources. Their packages are installed as root and are not tested with FreeSense. The FreeSense repositories always take priority: a custom repository can add packages, but it can never replace one FreeSense provides.'),
		undefined, 'warn'));

	const toolbarNode = toolbar();
	const count = countLabel(message('repository'), message('repositories'));
	count.update(state.system.length + 1 + state.custom.length);
	toolbarNode.append(count, toolbarFill());
	if (operations.refreshPackageRepository) {
		toolbarNode.append(actionForm({descriptor: operations.refreshPackageRepository, command: 'refreshPackageRepository', computed: {repository: () => ''},
			label: message('Refresh all package lists'), icon: 'refresh', text: true, api, signal,
				done: () => ctx.navigate(base + '/install', message('The package list is being fetched.'))}));
	}
	if (operations.savePackageRepository && state.custom.length < state.max) {
		toolbarNode.append(addButton(message('Add repository'), () => openEditor(content, {descriptor: operations.savePackageRepository, title: message('Add repository'),
			values: {revision: state.revision, id: '', enable: true, name: '', descr: '', url: 'https://', signature_type: 'fingerprints', key: '',
				ack_unsigned: false}}, api, signal, refresh), ''));
	}
	content.append(toolbarNode);

	const entry = (name, description) => { const cell = el('div'); cell.append(el('strong', name)); if (description) cell.append(el('div', description)); return cell; };
	const rows = [];
	for (const repo of state.system) {
		rows.push([entry(repo.name, repo.descr), repo.url, verification(repo), String(repo.priority), repo.enabled ? message('Built in') : badge(message('Disabled')), rowActions()]);
	}
	const sources = (name, enabled) => {
		const actions = rowActions();
		if (enabled && operations.refreshPackageRepository) {
			actions.append(actionForm({descriptor: operations.refreshPackageRepository, command: 'refreshPackageRepository', computed: {repository: () => name},
				label: message('Refresh the package list of {name}', {name}), icon: 'refresh', api, signal,
					done: () => ctx.navigate(base + '/install', message('The package list is being fetched.'))}));
		}
		if (enabled) actions.append(iconLink('package', message('Browse the packages of {name}', {name}), base + '/available#repository=' + encodeURIComponent(name)));
		return actions;
	};
	const freebsd = state.freebsd;
	const freebsdActions = sources(freebsd.name, freebsd.enabled);
	if (operations.setFreebsdRepository) {
		freebsdActions.append(actionForm({descriptor: operations.setFreebsdRepository, command: 'setFreebsdRepository', computed: {
			revision: () => state.revision, enable: () => !freebsd.enabled},
			label: freebsd.enabled ? message('Disable the FreeBSD repository') : message('Enable the FreeBSD repository'), icon: freebsd.enabled ? 'pause' : 'play', api, signal,
			confirmation: freebsd.enabled ? undefined : message('Enable the FreeBSD package repository? Its packages are not tested with FreeSense.'),
			done: receipt => refresh(receipt.message)}));
	}
	rows.push([entry(freebsd.name, message('FreeBSD optional packages (rolling "latest" branch)')), 'pkg.FreeBSD.org', badge(message('Signed'), 'pass'), String(freebsd.priority),
		freebsd.enabled ? badge(message('Enabled'), 'pass') : badge(message('Disabled')), freebsdActions]);
	state.custom.forEach((repo, index) => {
		const actions = sources(repo.name, repo.enabled);
		const send = (command, label, icon, computed, kind, confirmation) => operations[command] &&
			actions.append(actionForm({descriptor: operations[command], command, computed: {
			revision: () => state.revision, id: () => repo.id, ...computed},
			label, icon, kind, confirmation, api, signal, done: receipt => refresh(receipt.message)}));
		if (index > 0) send('movePackageRepository', message('Move {name} up (higher priority)', {name: repo.name}), 'arrow-up', {direction: () => 'up'});
		if (index < state.custom.length - 1) send('movePackageRepository', message('Move {name} down (lower priority)', {name: repo.name}), 'arrow-down', {direction: () => 'down'});
		if (operations.savePackageRepository) {
			actions.append(iconButton('edit', message('Edit {name}', {name: repo.name}),
				() => openEditor(content, {descriptor: operations.savePackageRepository, title: message('Edit {name}', {name: repo.name}),
				values: {revision: state.revision, id: repo.id, enable: repo.enabled, name: repo.name, descr: repo.descr, url: repo.url,
					signature_type: repo.signatureType, key: '', ack_unsigned: repo.signatureType === 'none'}}, api, signal, refresh)));
		}
		send('togglePackageRepository', repo.enabled ? message('Disable {name}', {name: repo.name}) : message('Enable {name}', {name: repo.name}), repo.enabled ? 'pause' : 'play', {});
		send('deletePackageRepository', message('Delete {name}', {name: repo.name}), 'delete', {}, 'danger',
			message('Delete the repository {name}? Packages already installed from it stay installed.', {name: repo.name}));
		rows.push([entry(repo.name, repo.descr), repo.url, verification(repo), String(repo.priority),
			repo.enabled ? badge(message('Enabled'), 'pass') : badge(message('Disabled')), actions]);
	});
	content.append(table([message('Repository'), message('Address'), message('Verification'), message('Priority'), message('Status'), 'Actions'], rows, {numeric: [3]}));
	if (state.custom.length === 0) content.append(el('p', message('No custom repositories yet.')));
	content.append(
		helpNote(
		message(
		'When two repositories offer the same package, the one with the higher priority wins, whatever the versions are. FreeSense repositories use 10-100; custom repositories use 1-5 and the FreeBSD repository 0.')));
}
