/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {asIconButton, emptyState, style, el, errorOutput, labeled} from '../shared/ui.js';
import {registerForm} from '../shared/commands.js';
import {rowCommand} from '../shared/settings-form.js';
import {saveFile} from './backup-file.js';
import {message as translated, formatNumber} from '../shared/language.js';

const path = '/api/v1/diagnostics/configuration-history';
const byteCount = {format: value => formatNumber(value, {style: 'unit', unit: 'byte', unitDisplay: 'short'})};
const labels = {changed: 'Changed', added: 'Added', removed: 'Removed'};

export async function configurationHistoryPage(content, api, signal, table, reload) {
	const [{current, revisions, notes = {}, currentNote = null, format, currentBytes, revisionBytes, retention}, registry] = await Promise.all([api.request(path, {signal}), api.request('/api/v1/forms', {signal})]);
	const operation = 'restoreNetworkConfiguration';
	const descriptor = registry.operations[operation];
	const remove = registry.operations.deleteConfigurationBackup;
	if (signal.aborted) return;
	const retentionOperation = 'saveConfigurationBackupRetention';
	const retentionDescriptor = registry.operations[retentionOperation];
	if (retentionDescriptor) {
		const settings = el('details');
		const form = el('form');
		const limit = labeled(form, translated('Maximum backups'), el('input'));
		limit.type = 'number';
		limit.dataset.computed = 'limit';
		limit.min = 0;
		limit.max = retention.maximumLimit;
		limit.placeholder = retention.defaultLimit;
		limit.value = retention.limit ?? '';
		const storedBytes = Object.values(revisionBytes).reduce((total, bytes) => total + bytes, 0);
		const save = el('button', translated('Save retention settings'));
		save.type = 'submit';
		save.disabled = true;
		form.append(el('p', translated('Older backups are removed when the limit is reduced. Enter 0 to keep none, or leave empty to use the default of ') + retention.defaultLimit + '.'),
			el('p', translated('Retained configuration data: ') + byteCount.format(storedBytes)), save, errorOutput());
		settings.append(el('summary', translated('Configuration history settings')), form);
		content.append(settings);
		registerForm(form, {descriptor: retentionDescriptor, signal, computed: {
			revision: () => retention.editRevision,
			limit: () => (limit.value === '' && !limit.validity.badInput) ? undefined : limit.valueAsNumber,
		},
			async execute(body) {
				const result = await api.request(retentionDescriptor.path, {method: retentionDescriptor.method, command: retentionOperation, body, signal});
				if (!signal.aborted) await reload('Maximum backups saved. Keeping up to ' + result.effectiveLimit + '.');
			}});
	}
	const entries = Object.entries(revisions);
	const details = el('section');
	const status = el('p');
	status.setAttribute('role', 'status');
	let sequence = 0;
	async function compare(revision, against) {
		const active = ++sequence;
		status.textContent = translated('Comparing ') + revision;
		details.replaceChildren();
		try {
			const query = new URLSearchParams({revision});
			if (against !== 'current') query.set('against', against);
			const result = await api.request(path, {query, signal});
			if (signal.aborted || sequence !== active) return;
			status.textContent = '';
			details.append(el('h2', translated('Changes from ') + revision + ' to ' + against));
			details.append(result.changes.length ? table(['Section','Change'], result.changes.map(row => [row.section, labels[row.change]]))
				: el('p', translated('No section changes.')));
			if (descriptor && result.canRestore) {
				const form = el('form');
				const submit = el('button', translated('Restore network settings'));
				submit.type = 'submit';
				submit.disabled = true;
				form.append(el('p', translated('This saves the earlier network and firewall settings. Apply each affected service separately.')), submit, errorOutput());
				details.append(form);
				registerForm(form, {descriptor, signal, computed: {id: () => revision, revision: () => result.editRevision},
					async execute(body) {
						const receipt = await api.request(descriptor.path, {method: descriptor.method, command: operation, body, signal});
						if (!signal.aborted) await reload('Restored settings for ' + receipt.restored.join(', ') + '. Apply the affected services to activate them.');
					}});
			}
		} catch (error) {
			if (!signal.aborted && sequence === active) status.textContent = error.message;
		}
	}
	const who = note => note ? [note.user, note.description] : ['', ''];
	const rows = [[current, 'Current', ...who(currentNote), format, byteCount.format(currentBytes), '']];
	for (const [revision, timestamp] of entries) {
		const button = el('button', translated('Compare with current'));
		button.type = 'button';
		style(button, 'button.secondary');
		button.addEventListener('click', () => compare(revision, 'current'), {signal});
		const actions = el('div');
		style(actions, 'rowActions');
		actions.append(button);
		const download = registry.operations.downloadConfigurationRevision, revert = registry.operations.restoreConfigurationRevision;
		if (download) {
			actions.append(rowCommand({icon: 'download', label: translated('Download backup {revision}', {revision}), command: 'downloadConfigurationRevision',
				descriptor: download, values: {id: revision}, api, signal, done: saveFile}));
		}
		if (revert) {
			actions.append(rowCommand({icon: 'reset', label: translated('Restore the whole configuration {revision}', {revision}), command: 'restoreConfigurationRevision',
				descriptor: revert, values: {id: revision, reboot: true}, api, signal, danger: true,
				confirmation: 'Restore the whole configuration from ' + timestamp + ', users and passwords included, and reboot the firewall?',
				done: receipt => reload([receipt.message, ...receipt.warnings ?? []].join(' '))}));
		}
		if (remove) {
			const form = el('form');
			const submit = el('button', translated('Delete backup'));
			style(submit, 'button.secondary');
			submit.type = 'submit';
			submit.disabled = true;
			submit.setAttribute('aria-label', translated('Delete backup ') + revision);
			asIconButton(submit, 'delete', 'danger');
			form.append(submit, errorOutput());
			actions.append(form);
			registerForm(form, {descriptor: remove, signal, computed: {id: () => revision},
				async execute(body) {
					await api.request(remove.path, {method: remove.method, command: 'deleteConfigurationBackup', body, signal});
					if (!signal.aborted) await reload('Deleted backup ' + revision + '.');
				}});
		}
		rows.push([timestamp, revision, ...who(notes[revision]), format, byteCount.format(revisionBytes[revision]), actions]);
	}
	const listing = table(['Date', 'Revision', 'Changed by', 'Description', 'Version', 'Size', 'Actions'], rows);
	content.append(listing);
	if (entries.length) {
		const filters = el('div');
		const search = labeled(filters, translated('Search configuration history'), el('input'));
		search.type = 'search';
		const empty = emptyState(translated('No backups match the search.'));
		empty.hidden = true;
		empty.setAttribute('role', 'status');
		const previous = [...listing.querySelectorAll('tbody tr')].slice(1);
		search.addEventListener('input', () => {
			const value = search.value.trim().toLowerCase();
			let found = 0;
			previous.forEach((row, index) => {
				row.hidden = !rows[index + 1].slice(0, 4).some(cell => cell.toLowerCase().includes(value));
				if (!row.hidden) found++;
			});
			empty.hidden = found > 0;
		}, {signal});
		listing.before(filters);
		listing.after(empty);
	}
	if (entries.length) {
		const form = el('form');
		const older = labeled(form, translated('Older revision'), el('select'));
		const newer = labeled(form, translated('Newer revision'), el('select'));
		older.name = 'revision';
		newer.name = 'against';
		newer.add(new Option('Current', 'current'));
		for (const [revision, timestamp] of entries) {
			const label = timestamp + ' (' + revision + ')';
			older.add(new Option(label, revision));
			newer.add(new Option(label, revision));
		}
		const options = Object.keys(revisions);
		function constrainNewer() {
			const index = options.indexOf(older.value);
			for (const item of newer.options) {
				item.disabled = item.value !== 'current' && options.indexOf(item.value) >= index;
			}
			if (newer.selectedOptions[0]?.disabled) newer.value = 'current';
		}
		older.addEventListener('change', constrainNewer, {signal});
		constrainNewer();
		const button = el('button', translated('Compare revisions'));
		button.type = 'submit';
		button.disabled = true;
		form.append(button, errorOutput());
		content.append(form);
		registerForm(form, {signal, descriptor: {encoding:'json', fields:{
			revision:{type:'enum', required:true, choices:options},
			against:{type:'enum', required:true, choices:['current', ...options]},
		}}, execute: values => compare(values.revision, values.against)});
	}
	if (!entries.length) content.append(emptyState(translated('No previous configurations saved.')));
	content.append(status, details);
}
