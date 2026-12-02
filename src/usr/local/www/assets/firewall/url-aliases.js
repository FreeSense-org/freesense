/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {applyChanges} from '../shared/apply-changes.js';
import {addButton, labeled} from '../shared/ui.js';
import {listToolbar, settingsForm} from '../shared/settings-form.js';
import {registerForm} from '../shared/commands.js';
import {message, serverMessage} from '../shared/language.js';

const TYPES = {url: 'URL (IPs)', url_ports: 'URL (Ports)', urltable: 'URL Table (IPs)', urltable_ports: 'URL Table (Ports)'};

export async function urlAliasPage({signal, edit, selected, listingAllowed, api, content, node, table, refresh}) {
	const [listing, forms] = await Promise.all([listingAllowed ? api.request('/api/v1/firewall/aliases/urls', {signal}) : null,
		edit ? api.request('/api/v1/forms', {signal}) : null]);
	if (signal.aborted) return;
	await applyChanges(content, {operations: forms?.operations, operation: 'applyAliases', api, signal});
	if (signal.aborted) return;
	const draft = listing ?? {revision: forms?.operations?.saveUrlAlias?.currentRevision, aliases: []};
	if (typeof draft?.revision !== 'string' || !Array.isArray(draft.aliases)
		|| !draft.aliases.every(alias => typeof alias.name === 'string' && Array.isArray(alias.urls))) throw new Error(message('Invalid URL aliases.'));
	const save = forms?.operations?.saveUrlAlias;
	if (save) content.append(listToolbar(addButton(message('Add alias'), () => {
		if (select.value !== '') {
			select.value = '';
			draw();
		}
		editor.querySelector('[name="name"]')?.focus();
	})));
	if (draft.aliases.length) {
		content.append(table(['Name', 'Type', 'Entries', 'Last update', 'Result'].map(text => message(text)), draft.aliases.map(alias => [alias.name,
			message(TYPES[alias.type] ?? alias.type), String(alias.entries), alias.updated || message('Never'), serverMessage(alias.error || 'OK')])));
	} else {
		content.append(node('p', message('No URL aliases are configured.'), 'quiet'));
	}
	if (!save) return;
	const picker = node('div');
	const select = node('select');
	select.add(new Option(message('New alias'), ''));
	for (const alias of draft.aliases) select.add(new Option(alias.name, alias.name));
	if (draft.aliases.some(alias => alias.name === selected)) select.value = selected;
	labeled(picker, message('Saved alias'), select);
	const editor = node('div');
	content.append(picker, editor);
	function draw() {
		editor.replaceChildren();
		const alias = draft.aliases.find(item => item.name === select.value);
		editor.append(node('p',
			message('Lists are downloaded when saved. A URL table takes one URL and its own update frequency; other types update daily.'), 'quiet'));
		settingsForm(editor, {operation: 'saveUrlAlias', descriptor: {...save},
			values: {revision: draft.revision, name: alias?.name ?? '', type: alias?.type ?? 'urltable', urls: alias?.urls ?? [''], days: alias?.days ?? 1},
			title: message(alias ? 'Edit URL alias' : 'New URL alias'), submit: message('Save alias'), api, signal,
			saved: () => refresh(message('URL alias saved.'), name.value)});
		const name = editor.querySelector('[name="name"]');
		name.readOnly = Boolean(alias);
		if (!alias) return;
		for (const [operation, text, done] of [['updateUrlAlias', 'Update now', null], ['removeUrlAlias', 'Remove alias', 'URL alias removed.']]) {
			const descriptor = forms.operations[operation];
			if (!descriptor) continue;
			const form = node('form');
			for (const [field, value] of Object.entries({revision: draft.revision, name: alias.name})) {
				const input = node('input');
				input.type = 'hidden'; input.name = field; input.value = value; form.append(input);
			}
			const error = node('p', '', 'error');
			error.dataset.formError = ''; error.setAttribute('role', 'alert');
			const nameError = node('p', '', 'error');
			nameError.dataset.errorFor = 'name'; nameError.setAttribute('role', 'alert');
			const button = node('button', message(text), 'secondary');
			button.type = 'submit'; button.disabled = true;
			form.append(nameError, error, button); editor.append(form);
			registerForm(form, {descriptor, signal,
				confirmation: done === null ? undefined : () => message('Remove the saved URL alias {name}?', {name: alias.name}),
				async execute(body) {
					const result = await api.request(descriptor.path, {method: descriptor.method, command: operation, body, signal});
					if (!signal.aborted) await refresh(done ? message(done) : serverMessage(result?.message ?? 'URL alias updated.'), done ? '' : alias.name);
				}});
		}
	}
	select.addEventListener('change', draw, {signal});
	draw();
}
