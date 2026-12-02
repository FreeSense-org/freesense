/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > Advanced > System Tunables. The merged list of built-in defaults and custom tunables with search, a state filter and
// paging; add and edit open a dialog holding a descriptor-driven form; Delete removes a custom entry; saved changes wait for
// an explicit Apply, which sets and verifies the kernel values. Every control comes from shared/ui.js roles.
import {registerForm} from '../shared/commands.js';
import {settingsForm} from '../shared/settings-form.js';
import {addButton, asIconButton, button, emptyState, el, errorOutput, hint, iconButton, labeled, modal, rowActions, style, toolbar as uiToolbar, toolbarFill, formCancel} from '../shared/ui.js';
import {table} from '../shared/page-parts.js';
import {message as translated} from '../shared/language.js';

const pageSize = 25;
let serial = 0;

const field = (root, name) => root.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');

function deleteForm(row, state, descriptor, api, signal, refresh) {
	const form = el('form');
	const submit = el('button', translated('Delete'));
	submit.type = 'submit';
	submit.setAttribute('aria-label', translated('Delete ') + row.name);
	asIconButton(submit, 'delete', 'danger');
	form.append(submit, errorOutput());
	registerForm(form, {descriptor, signal, computed: {revision: () => state.revision, id: () => row.id},
		confirmation: () => 'Delete the custom tunable ' + row.name + '? A built-in tunable returns to its default value once the change is applied.',
		async execute(body) {
			await api.request(descriptor.path, {method: descriptor.method, command: 'removeSystemTunable', body, signal});
			if (!signal.aborted) await refresh('Tunable deleted. Apply the changes to restore the running value.');
		}});
	return form;
}

function openEditor(content, row, state, operation, descriptor, api, signal, refresh) {
	const editor = modal({host: content, signal});
	const dialog = editor.dialog;
	content.append(dialog);
	const custom = row?.state === 'custom';
	const values = {revision: state.revision, id: row?.id ?? '', tunable: row?.name ?? '',
		value: custom && row.usesDefault ? 'default' : row?.value ?? '', descr: row?.note ?? '', acknowledge: false};
	settingsForm(dialog, {operation, descriptor, values, title: row ? 'Edit ' + row.name : 'Add tunable', submit: 'Save', api, signal,
		saved: async () => {
			editor.close();
			await refresh('Tunable saved. Apply the changes to set it in the kernel.');
		}});
	const form = dialog.querySelector('form');
	const heading = dialog.querySelector('h2');
	heading.id = 'tunable-dialog-' + (++serial);
	editor.labelBy(heading);
	const id = field(form, 'id');
	if (id) {
		id.type = 'hidden';
		id.closest('[data-field]').hidden = true;
	}
	if (row && !custom) field(form, 'tunable').readOnly = true;
	field(form, 'tunable').closest('[data-field]').after(hint(translated('A kernel setting such as net.inet.tcp.blackhole. Letters, digits, ".", "-", "_" and "%".')));
	field(form, 'value').closest('[data-field]').after(hint(translated('Letters, digits, "-", "_", "%" and "/". Use "default" for the built-in value.')));
	// The acknowledgement only appears when the server says the setting is sensitive.
	const acknowledge = field(form, 'acknowledge').closest('[data-field]');
	const message = form.querySelector('[data-error-for="acknowledge"]');
	acknowledge.hidden = true;
	new MutationObserver(() => { acknowledge.hidden = message.textContent === ''; }).observe(message, {childList: true, characterData: true, subtree: true});
	formCancel(form, () => editor.close());
	editor.open();
}

function listing(content, state, operations, api, signal, table, refresh) {
	const write = Boolean(operations.createSystemTunable);
	const toolbar = uiToolbar();
	const search = labeled(toolbar, translated('Search tunables'), el('input'));
	search.type = 'search';
	search.placeholder = translated('Search tunables…');
	const filter = labeled(toolbar, translated('Show'), el('select'));
	for (const [value, label] of [['', 'All'], ['custom', 'Custom'], ['default', 'Default']]) filter.add(new Option(label, value));
	if (write) {
		const add = addButton(translated('Add tunable'), () => openEditor(content, null, state, 'createSystemTunable', operations.createSystemTunable, api, signal, refresh), '');
		toolbar.append(toolbarFill(), add);
	}
	const results = el('div');
	const pager = uiToolbar();
	pager.dataset.pager = '';
	content.append(toolbar, results, pager);
	let page = 0;
	function display() {
		const term = search.value.toLowerCase().trim();
		const rows = state.rows.filter(row => (!filter.value || row.state === filter.value)
			&& (!term || [row.name, row.value, row.descr].some(text => text.toLowerCase().includes(term))));
		page = Math.min(page, Math.max(0, Math.ceil(rows.length / pageSize) - 1));
		const shown = rows.slice(page * pageSize, (page + 1) * pageSize).map(row => {
			const name = el('div');
			name.append(row.name);
			if (row.descr) name.append(hint(row.descr));
			const value = el('div');
			value.append(row.state === 'custom' && row.usesDefault ? '(default value)' : row.value);
			if (row.running !== null && row.running !== row.value && !(row.usesDefault && row.state === 'custom' && row.running === row.defaultValue)) {
				value.append(hint(translated('Running value: ') + row.running));
			}
			const cells = [name, value, row.state === 'custom' ? 'Custom' : 'Default'];
			const actions = rowActions();
			if (write && operations.editSystemTunable) {
				const edit = iconButton('edit', 'Edit', () => openEditor(content, row, state, 'editSystemTunable', operations.editSystemTunable, api, signal, refresh));
				edit.setAttribute('aria-label', translated('Edit ') + row.name);
				actions.append(edit);
			}
			if (row.state === 'custom' && operations.removeSystemTunable) actions.append(deleteForm(row, state, operations.removeSystemTunable, api, signal, refresh));
			cells.push(actions);
			return cells;
		});
		results.replaceChildren(shown.length ? table(['Tunable', 'Value', 'State', 'Actions'], shown, {sortable: [0, 2]}) : emptyState(translated('No matching tunables.')));
		const last = Math.ceil(rows.length / pageSize);
		pager.replaceChildren();
		if (last > 1) {
			const previous = button(translated('Previous'), () => { page -= 1; display(); });
			const next = button(translated('Next'), () => { page += 1; display(); });
			previous.disabled = page === 0;
			next.disabled = page >= last - 1;
			pager.append(previous, el('span', ' Page ' + (page + 1) + ' of ' + last + ' (' + rows.length + ' tunables) '), next);
		}
	}
	search.addEventListener('input', () => { page = 0; display(); });
	filter.addEventListener('change', () => { page = 0; display(); });
	display();
}

async function tunablesPage(content, api, signal, table, refresh) {
	const [state, registry] = await Promise.all([api.request('/api/v1/system/advanced/tunables', {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const operations = registry.operations;
	if (state.bootSkip) {
		content.append(style(el('p', state.bootSkip + ' Applying the tunables below switches them on again.'), 'notice'));
	}
	if (state.failures.length) {
		const failed = el('section');
		failed.append(el('h2', translated('The kernel refused these values')));
		for (const failure of state.failures) failed.append(el('p', failure.name + ': ' + failure.message));
		content.append(failed);
	}
	if (state.pending) {
		content.append(style(el('p', translated('The firewall tunables have changed. The changes must be applied for them to take effect.')), 'notice'));
		if (operations.applySystemTunables) {
			settingsForm(content, {operation: 'applySystemTunables', descriptor: operations.applySystemTunables, values: {revision: state.revision},
				title: 'Apply changes', submit: 'Apply Changes', api, signal, saved: receipt => refresh(receipt.message)});
		}
	}
	if (!state.kernelAvailable) content.append(hint(translated('The running kernel values could not be read.')));
	listing(content, state, operations, api, signal, table, refresh);
	content.append(hint(translated('These options are intended for advanced users. Saved changes take effect after Apply.')));
}

export async function render(ctx) {
	await tunablesPage(ctx.target, ctx.api, ctx.signal, table, message => ctx.reload(message));
}
