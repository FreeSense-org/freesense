/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > Package Manager: pieces the four pages share (Installed Packages, Available Packages, Repositories, Install): command
// buttons that submit one registered command, status badges, the package information dialog and the running-job notice.
import {registerForm} from '../shared/commands.js';
import {message} from '../shared/language.js';
import {asIconButton, badge, banner, button, el, errorOutput, hint, modal, modalFooter} from '../shared/ui.js';

export const base = '/system/packages';
export const installPath = base + '/install';

export const field = (root, name) => root.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');

/** The address of the Install tab with the operation to review. */
export function installAddress(operation, name, repository = '') {
	return installPath + '?' + new URLSearchParams({operation, name, repository}).toString();
}

/**
 * A form with one icon (or text) button that submits a registered command. `computed` supplies the field values, `confirmation` is the
 * question asked first when given, `done` runs with the receipt.
 */
export function actionForm({descriptor, command, computed, label, icon, kind = 'secondary', confirmation, api, signal, done, text = false}) {
	const form = el('form');
	const submit = el('button', label);
	submit.type = 'submit';
	submit.setAttribute('aria-label', label);
	if (!text) asIconButton(submit, icon, kind);
	form.append(submit, errorOutput());
	registerForm(form, {descriptor, signal, computed, confirmation: confirmation ? () => confirmation : undefined,
		async execute(body) {
			const receipt = await api.request(descriptor.path, {method: descriptor.method, command, body, signal});
			if (!signal.aborted) await done(receipt);
		}});
	return form;
}

/** The state of an installed package against the catalogues. */
export function statusBadge(row) {
	switch (row.status) {
		case 'current': return badge(message('Up to date'), 'pass');
		case 'update': {
			const item = badge(message('Update available'), 'warn');
			if (row.available) item.title = message('Available: {version}', {version: row.available});
			return item;
		}
		case 'newer': return badge(message('Newer than available'), 'info');
		case 'not_in_repository': {
			const item = badge(message('Not in repository'), 'warn');
			item.title = message('Package is installed, but is not available on a configured repository.');
			return item;
		}
		default: return badge(message('Unknown'));
	}
}

/** The three kinds of package: optional FreeSense packages, packages of a custom repository and the system. */
export function kindLabel(kind) {
	return {optional: message('Optional package'), custom: message('Custom repository'), system: message('System')}[kind] ?? kind;
}

/** A notice that links to the Install tab while a package operation runs. */
export function runningNotice(status) {
	if (status?.state !== 'running') return null;
	const link = el('a', message('Show progress'));
	link.href = installPath;
	link.dataset.page = '';
	const label = status.job?.package ? message('{operation} {name} is running.', {
		operation: operationLabel(status.job.operation), name: status.job.package}) : message('A package operation is running.');
	return banner(label, link, 'info');
}

export function operationLabel(operation) {
	return {install: message('Install'), reinstall: message('Reinstall'), upgrade: message('Update'), remove: message('Remove'), refresh: message('Refresh')}[operation] ?? operation;
}

/** A modal with the long description pkg has for a package. */
export async function showInformation(content, api, signal, page, name, repository = '') {
	const query = new URLSearchParams({info: name});
	if (repository) query.set('repository', repository);
	const info = modal({label: message('Information about {name}', {name}), host: content, signal, dismissible: true});
	const heading = el('h2', name);
	const text = el('pre');
	text.dataset.packageInfo = '';
	text.textContent = message('Loading…');
	info.dialog.append(heading, text, modalFooter(button(message('Close'), () => info.close())));
	info.open();
	try {
		const reply = await api.request('/api/v1' + page, {signal, query});
		text.textContent = reply.text;
	} catch (error) {
		text.replaceWith(hint(message('No information is available for this package.')));
	}
}

/** The list filters live in the URL fragment: it survives reloads and history without reaching the server. */
export function readFilters(defaults) {
	const found = new URLSearchParams(location.hash.slice(1));
	return Object.fromEntries(Object.entries(defaults).map(([key, value]) => [key, found.get(key) ?? value]));
}

export function writeFilters(values, defaults) {
	const kept = new URLSearchParams();
	for (const [key, value] of Object.entries(values)) if (value !== defaults[key] && value !== '') kept.set(key, value);
	const text = kept.toString();
	history.replaceState(history.state, '', location.pathname + location.search + (text ? '#' + text : ''));
}

/** A labelled select of a toolbar; `options` is a list of [value, label]. */
export function selectFilter(toolbarNode, labeled, label, options, value) {
	const select = labeled(toolbarNode, label, el('select'));
	for (const [optionValue, text] of options) select.append(new Option(text, optionValue));
	select.value = options.some(([optionValue]) => optionValue === value) ? value : options[0][0];
	return select;
}
