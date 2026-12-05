/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {applyChanges} from '../shared/apply-changes.js';
import {addButton, button, emptyState, iconButton, rowActions} from '../shared/ui.js';
import {editorDialog, listToolbar, rowCommand, settingsForm} from '../shared/settings-form.js';
import {message as t} from '../shared/language.js';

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
	const save = forms?.operations?.[saveId], remove = forms?.operations?.[removeId], importer = ports ? null : forms?.operations?.importAddressAlias;
	if (!save && (!remove || draft.aliases.length === 0)) {
		content.append(draft.aliases.length ? table(['Alias', 'Description', 'Members in order'], draft.aliases.map(alias => [alias.name, alias.descr ?? '', alias.members.join(', ')]))
			: node('p', 'No ' + title.toLowerCase() + 'es are configured.', 'quiet'));
		return;
	}
	const actions = alias => {
		const box = rowActions();
		if (save) box.append(iconButton('edit', t('Edit alias {name}', {name: alias.name}), () => open(alias.name)));
		if (save) box.append(iconButton('copy', t('Copy alias {name}', {name: alias.name}), () => open('', {name: copyName(alias.name), members: alias.members, descr: alias.descr ?? ''})));
		box.append(iconButton('download', t('Export alias {name}', {name: alias.name}), () => exportAlias(alias)));
		if (remove) box.append(rowCommand({icon: 'delete', label: t('Remove alias {name}', {name: alias.name}), command: removeId, descriptor: remove, danger: true,
			values: {revision: draft.revision, name: alias.name}, confirmation: 'Remove the saved ' + title.toLowerCase() + ' ' + alias.name + '?', api, signal,
			done: () => refresh(title + ' removed.')}));
		return box;
	};
	if (save) content.append(listToolbar(...(importer ? [button(t('Import aliases'), () => openImport(), 'secondary')] : []), addButton(t('Add alias'), () => open(''))));
	if (listing) content.append(draft.aliases.length ? table(['Alias', 'Description', 'Members in order', 'Actions'],
		draft.aliases.map(alias => [alias.name, alias.descr ?? '', alias.members.join(', '), actions(alias)])) : emptyState(t('No ') + title.toLowerCase() + 'es are configured.'));

	// The name of a copy: the original's, shortened to fit and not used yet.
	function copyName(name) {
		for (let number = 1; ; number++) {
			const suffix = number === 1 ? '_copy' : '_copy' + number, candidate = name.slice(0, 31 - suffix.length) + suffix;
			if (!draft.aliases.some(alias => alias.name.toLowerCase() === candidate.toLowerCase())) return candidate;
		}
	}
	// Export: the members one per line, with the note of a member after it, the form the import page reads.
	function exportAlias(alias) {
		const text = alias.members.map((member, index) => alias.details?.[index] ? member + ' # ' + alias.details[index] : member).join('\n') + '\n';
		const link = document.createElement('a');
		link.href = URL.createObjectURL(new Blob([text], {type: 'text/plain'}));
		link.download = alias.name + '.txt';
		link.click();
		setTimeout(() => URL.revokeObjectURL(link.href), 1000);
	}
	function openImport() {
		editorDialog({host: content, signal}, editor => {
			settingsForm(editor, {operation: 'importAddressAlias', descriptor: importer, textareas: ['text'],
				values: {revision: draft.revision, name: '', descr: '', text: ''}, title: 'Import aliases', submit: 'Import', api, signal,
				saved: () => refresh(title + ' imported.')});
			editor.querySelector('h2').after(node('p', 'One address, network, address range (first-last) or host name per line, optionally followed by # and a description. The new alias is saved as it is typed.', 'quiet'));
		});
	}

	// `prefill` comes from another page (DNS lookup): the members to offer for an alias.
	function open(value, prefill = null) {
		const alias = draft.aliases.find(item => item.name === value);
		editorDialog({host: content, signal}, editor => {
			const descriptor = {...save};
			if (prefill && alias) descriptor.confirmation = 'Replace the saved members of ' + alias.name + '?';
			settingsForm(editor, {operation: saveId, descriptor,
				values: {revision: draft.revision, name: alias?.name ?? prefill?.name ?? '', descr: prefill?.descr ?? alias?.descr ?? '', members: prefill?.members ?? alias?.members ?? ['']},
				// Member notes are kept with the members that stay; the import page and the API set them.
				hidden: {details: undefined},
				title: (alias ? 'Edit ' : 'New ') + title.toLowerCase(), submit: 'Save alias', api, signal,
				saved: () => refresh(title + ' saved.', name.value)});
			editor.querySelector('h2').after(node('p',
				ports ? 'Enter a port number, service name, inclusive range (8000:8010), or @Alias per member.' : 'Enter one IP address, network prefix, address range (first-last), hostname or @Alias reference per member. A range is saved as the networks that cover it. Saving updates the firewall draft.',
				'quiet'));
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
		});
	}
	// A proposal opens the editor at once; without the list the editor is the page.
	if (save && (proposed || !listing)) open(proposed?.name && draft.aliases.some(item => item.name === proposed.name) ? proposed.name : selected && !listing ? selected : '', proposed);
}
