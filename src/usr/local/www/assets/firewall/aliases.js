/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {applyChanges} from '../shared/apply-changes.js';
import {labeled} from '../shared/ui.js';
import {settingsForm} from '../shared/settings-form.js';
import {registerForm} from '../shared/commands.js';

export async function aliasPage({signal, edit, selected, proposed, ports, listingAllowed, api, content, node, table, facts, refresh}) {
	const saveId = ports ? 'savePortAlias' : 'saveAddressAlias';
	const removeId = ports ? 'removePortAlias' : 'removeAddressAlias';
	const title = ports ? 'Port alias' : 'Address alias';
	const [listing, forms] = await Promise.all([listingAllowed ? api.request('/api/v1/firewall/aliases' + (ports ? '/ports' : ''), {signal}) : null,
		edit ? api.request('/api/v1/forms', {signal}) : null]);
	if (signal.aborted) return;
	await applyChanges(content, {operations: forms?.operations, operation: 'applyAliases', api, signal});
	if (signal.aborted) return;
	const draft = listing ?? {revision: forms?.operations?.[saveId]?.currentRevision, aliases: []};
	if (typeof draft?.revision !== 'string' || !Array.isArray(draft.aliases)
		|| !draft.aliases.every(alias => typeof alias.name === 'string' && Array.isArray(alias.members)
			&& alias.members.every(member => typeof member === 'string'))) throw new Error('Invalid firewall aliases.');
	const save = forms?.operations?.[saveId], remove = forms?.operations?.[removeId];
	if (!save && (!remove || draft.aliases.length === 0)) {
		content.append(draft.aliases.length ? table(['Alias', 'Members in order'], draft.aliases.map(alias => [alias.name, alias.members.join(', ')]))
			: node('p', 'No ' + title.toLowerCase() + 'es are configured.', 'quiet'));
		return;
	}
	const picker = node('div');
	const select = node('select');
	if (save) select.add(new Option('New alias', ''));
	for (const alias of draft.aliases) select.add(new Option(alias.name, alias.name));
	if (draft.aliases.some(alias => alias.name === selected)) select.value = selected;
	labeled(picker, 'Saved alias', select);
	const editor = node('div');
	if (listing) content.append(picker);
	content.append(editor);
	function draw(prefill = null) {
		editor.replaceChildren();
		const alias = draft.aliases.find(item => item.name === select.value);
		if (save) {
			editor.append(
				node(
				'p',
				ports ? 'Enter a port number, service name, inclusive range (8000:8010), or @Alias per member.' : 'Enter one IP address, network prefix, fully qualified hostname or @Alias reference per member. Saving updates the firewall draft.',
				'quiet'));
			const descriptor = {...save};
			if (prefill && alias) descriptor.confirmation = 'Replace the saved members of ' + alias.name + '?';
			settingsForm(editor, {operation: saveId, descriptor,
				values: {revision: draft.revision, name: alias?.name ?? prefill?.name ?? '', members: prefill?.members ?? alias?.members ?? ['']},
				title: (alias ? 'Edit ' : 'New ') + title.toLowerCase(), submit: 'Save alias', api, signal,
				saved: () => refresh(title + ' saved.', name.value)});
			const name = editor.querySelector('[name="name"]');
			name.readOnly = Boolean(alias);
			if (!alias) {
				const updateConfirmation = () => {
				descriptor.confirmation = !listing ? 'Save these members under ' + name.value + '?'
					: draft.aliases.some(item => item.name === name.value) ? 'Replace the saved members of ' + name.value + '?' : '';
				};
				name.addEventListener('input', updateConfirmation, {signal});
				if (prefill) updateConfirmation();
			}
		} else if (alias) {
			editor.append(facts([['Members in order', alias.members.join(', ')]]));
		}
		if (!alias || !remove) return;
		const form = node('form');
		for (const [field, value] of Object.entries({revision: draft.revision, name: alias.name})) {
			const input = node('input');
			input.type = 'hidden'; input.name = field; input.value = value; form.append(input);
		}
		const error = node('p', '', 'error');
		error.dataset.formError = ''; error.setAttribute('role', 'alert');
		const nameError = node('p', '', 'error');
		nameError.dataset.errorFor = 'name'; nameError.setAttribute('role', 'alert');
		const button = node('button', 'Remove alias', 'secondary');
		button.type = 'submit'; button.disabled = true;
		form.append(nameError, error, button); editor.append(form);
		registerForm(form, {descriptor: remove, signal, confirmation: () => 'Remove the saved ' + title.toLowerCase() + ' ' + alias.name + '?',
			async execute(body) {
				await api.request(remove.path, {method: remove.method, command: removeId, body, signal});
				if (!signal.aborted) await refresh(title + ' removed.');
			}});
	}
	select.addEventListener('change', () => draw(), {signal});
	draw(proposed);
}
