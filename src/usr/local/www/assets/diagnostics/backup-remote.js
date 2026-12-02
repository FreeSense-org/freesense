/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Diagnostics > Backup & Restore > Remote Backup (pinned diag_backup_remote.php and its edit page): the target list with its
// row actions, the target editor in a dialog, browse and restore of the files on a target, and the schedule settings.
import {editorDialog, rowCommand, settingsForm, withHelp} from '../shared/settings-form.js';
import {message, serverMessage} from '../shared/language.js';
import {addButton, badge, banner, button, choices, el, emptyState, hint, iconButton, labeled, rowActions, showWhen, toolbar, toolbarFill} from '../shared/ui.js';
import {table} from '../shared/page-parts.js';
import {saveFile} from './backup-file.js';

const endpoint = '/api/v1/diagnostics/backup/remote';
const types = {s3: 'S3-compatible (AWS S3, Cloudflare R2, MinIO, Backblaze B2)', webdav: 'WebDAV (Nextcloud, ownCloud, NAS)', sftp: 'SFTP (SSH key)'};
const shortTypes = {s3: 'S3', webdav: 'WebDAV', sftp: 'SFTP'};
const frequencies = {none: 'No schedule (on change and manual only)', hourly: 'Hourly', daily: 'Daily', weekly: 'Weekly'};
const weekdays = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
const typeFields = {
	s3: ['s3_endpoint', 's3_region', 's3_bucket', 's3_prefix', 's3_path_style', 's3_access_key', 's3_secret_key'],
	webdav: ['dav_url', 'dav_username', 'dav_password'],
	sftp: ['sftp_host', 'sftp_port', 'sftp_username', 'sftp_path', 'sftp_hostkey'],
};
const targetHelp = {
	descr: 'A name for this target, used in the status list and alerts.',
	retention: 'Backups of this firewall to keep on the target (default 30). Other files are never touched.',
	include_extra: 'DHCP leases and the captive portal database.',
	s3_endpoint: 'The server URL. Cloudflare R2: https://<account-id>.r2.cloudflarestorage.com. Use https.',
	s3_region: 'For example us-east-1. Use "auto" for Cloudflare R2.',
	s3_prefix: 'Folder inside the bucket, for example "freesense/site-a".',
	s3_path_style: 'Needed by most MinIO setups.',
	s3_secret_key: 'Use a key limited to this bucket with read, write, list and delete permissions.',
	dav_url: 'For example https://cloud.example.com/remote.php/dav/files/user/freesense/. Use https.',
	dav_password: 'Prefer an app password limited to this folder.',
	sftp_path: 'An existing directory, relative to the login directory unless it starts with "/".',
	sftp_hostkey: 'Compare the fingerprint with the server before saving. Connections fail if the key ever changes.',
};
const settingsHelp = {
	enable: 'Upload encrypted configuration backups to the targets.',
	passphrase: 'At least 12 characters. Store it away from the firewall: without it the backups cannot be restored.',
	onchange: 'Also back up within five minutes after each configuration change.',
	notify_success: 'Failures always notify. This also reports each successful upload.',
};

const labelled = map => Object.fromEntries(Object.entries(map).map(([key, text]) => [key, message(text)]));

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const operations = registry.operations ?? {};
	const editable = Boolean(operations.saveRemoteBackupTarget);
	const result = el('div');
	result.setAttribute('aria-live', 'polite');
	const run = async (operation, values) => api.request(operations[operation].path,
		{method: operations[operation].method, command: operation, body: values, signal});

	if (!state.settings.enable && state.targets.length) {
		target.append(banner(message('Remote backup is turned off; targets are only used for manual backups.'), undefined, 'warn'));
	}
	target.append(result);
	const add = kind => addButton(message('Add target'), () => edit(null), kind);
	if (editable) target.append(toolbar(toolbarFill(), add()));
	if (!state.targets.length) {
		target.append(emptyState(message('No backup targets yet.'), message('Add an SFTP, S3 or WebDAV target to keep encrypted copies of the configuration off the firewall.'),
			editable ? add('secondary') : undefined));
	} else {
		target.append(table([message('Target'), message('Status'), message('Last success'), message('Last result'), message('Actions')], state.targets.map(row => {
			const name = row.descr || row.id;
			const label = el('div');
			label.append(el('strong', name), el('div', shortTypes[row.type] ?? row.type));
			const status = !row.enable ? badge(message('Disabled')) : row.last_error ? badge(message('Failed'), 'block')
				: row.last_success ? badge(message('OK'), 'pass') : badge(message('Not run yet'));
			const last = el('div', row.last_success || message('Never'));
			if (row.last_file) last.append(el('div', row.last_file));
			const actions = [];
			if (editable) {
				const command = (action, icon, text, extra = {}) => rowCommand({icon, label: message(text, {name}), command: 'runRemoteBackupAction',
					descriptor: operations.runRemoteBackupAction, values: {id: row.id, action}, api, signal,
					done: receipt => ctx.reload(serverMessage(receipt.message)), ...extra});
				actions.push(command('run', 'upload', 'Back up to {name} now'),
					iconButton('view', message('Browse and restore backups on {name}', {name}), () => browse(row, name)),
					command('test', 'link', 'Test the connection to {name}'),
					iconButton('edit', message('Edit {name}', {name}), () => edit(row)),
					command('toggle', row.enable ? 'pause' : 'play', row.enable ? 'Disable {name}' : 'Enable {name}'),
					command('delete', 'delete', 'Delete {name}', {danger: true,
						confirmation: message('Delete the backup target {name}? Backups already uploaded to it are not deleted.', {name})}));
			}
			return [label, status, last, row.last_error ? serverMessage(row.last_error) : row.attempted ? message('OK') : '', rowActions(...actions)];
		})));
	}
	target.append(hint(message('Backups are encrypted on the firewall. The .sha256 file beside each one detects corruption, not tampering: restrict write access.')));
	settings();

	function settings() {
		const descriptor = operations.saveRemoteBackupSettings;
		if (!descriptor) return;
		const holder = el('div');
		holder.className = 'mt-7';
		target.append(holder);
		const current = state.settings;
		settingsForm(holder, {operation: 'saveRemoteBackupSettings', api, signal,
			descriptor: withHelp({...descriptor, choiceLabels: {frequency: frequencies}}, {...settingsHelp,
				...(current.hasPassphrase ? {passphrase: 'Stored. Leave empty to keep it; a change only affects new backups.'} : {})}),
			values: {...current, passphrase: '', passphrase_confirm: ''}, title: message('Settings'), submit: message('Save'),
			sections: [{title: message('Remote Backup'), icon: 'save', disclosure: true, open: !current.hasPassphrase,
				fields: ['enable', 'passphrase', 'passphrase_confirm']},
				{title: message('Schedule'), icon: 'schedule', disclosure: true, fields: ['frequency', 'weekday', 'hour', 'minute', 'onchange', 'notify_success']}],
			fieldEditors: {byName: {weekday: value => weekdayEditor(value)}},
			saved: receipt => ctx.reload(serverMessage(receipt.message))});
		const form = holder.querySelector('form');
		showWhen(form, ['weekday'], values => values.frequency === 'weekly');
		showWhen(form, ['hour'], values => ['daily', 'weekly'].includes(values.frequency));
		showWhen(form, ['minute'], values => values.frequency !== 'none');
	}

	function weekdayEditor(value) {
		const group = el('div');
		group.dataset.computed = 'weekday';
		const select = choices({choices: weekdays.map((day, index) => String(index))}, String(value),
			Object.fromEntries(weekdays.map((day, index) => [String(index), message(day)])));
		labeled(group, message('Weekday'), select);
		return {group, read: () => Number(select.value)};
	}

	function edit(row) {
		const values = {id: row?.id ?? '', enable: row?.enable ?? true, type: row?.type ?? 's3', descr: row?.descr ?? '',
			retention: String(row?.retention ?? 30), include_sshkeys: row?.include_sshkeys ?? false, include_extra: row?.include_extra ?? false,
			s3_path_style: row?.s3_path_style ?? false};
		for (const field of Object.values(typeFields).flat()) if (field !== 's3_path_style') values[field] = row?.[field] ?? '';
		if (!row) Object.assign(values, {s3_region: 'auto', s3_prefix: 'freesense', sftp_port: '22'});
		editorDialog({host: target, signal}, body => {
			const descriptor = operations.saveRemoteBackupTarget;
			const help = {...targetHelp};
			if (row?.has_s3_secret_key) help.s3_secret_key = 'Stored. Leave empty to keep it.';
			if (row?.has_dav_password) help.dav_password = 'Stored. Leave empty to keep it.';
			const fields = Object.keys(descriptor.fields).filter(name => name !== 'id');
			settingsForm(body, {operation: 'saveRemoteBackupTarget', api, signal, values, hidden: {id: () => values.id},
				descriptor: withHelp({...descriptor, choiceLabels: {type: labelled(types)}}, help),
				title: row ? message('Edit backup target') : message('Add backup target'), submit: message('Save'),
				sections: [{title: message('Backup Target'), icon: 'save', fields}],
				saved: receipt => ctx.reload(serverMessage(receipt.message))});
			const form = body.querySelector('form');
			for (const [type, names] of Object.entries(typeFields)) showWhen(form, names, current => current.type === type);
			hostKey(form, row);
		});
	}

	// "Fetch host key": the server's keys are offered by fingerprint and the chosen one is stored with the target.
	function hostKey(form, row) {
		const input = form.querySelector('[name="sftp_hostkey"]');
		const line = input.closest('[data-field]');
		const status = hint(row?.fingerprint ? message('Currently trusted: {fingerprint}', {fingerprint: row.fingerprint}) : message('No host key trusted yet.'));
		const found = el('div');
		const fetch = button(message('Fetch host key'), async () => {
			fetch.disabled = true;
			status.textContent = message('Fetching the host key.');
			try {
				const {keys} = await run('scanRemoteBackupHost', {sftp_host: form.querySelector('[name="sftp_host"]').value,
					sftp_port: form.querySelector('[name="sftp_port"]').value});
				const select = choices({choices: keys.map(item => item.key)}, keys[0].key,
					Object.fromEntries(keys.map(item => [item.key, item.fingerprint + ' (' + item.key.split(' ')[0] + ')'])));
				found.replaceChildren();
				labeled(found, message('Fingerprint to trust'), select);
				input.value = keys[0].key;
				select.addEventListener('change', () => { input.value = select.value; });
				status.textContent = message('Compare this fingerprint with the server before saving.');
			} catch (error) {
				status.textContent = serverMessage(error.message);
			} finally {
				fetch.disabled = false;
			}
		});
		const bar = el('div');
		bar.className = 'd-flex flex-wrap gap-3 mt-3';
		bar.append(fetch);
		line.append(bar, status, found);
		if (row?.sftp_pubkey) {
			const key = el('textarea');
			key.readOnly = true;
			key.rows = 3;
			key.value = row.sftp_pubkey;
			const box = el('div');
			labeled(box, message('Firewall public key'), key);
			box.append(hint(message('Add this line to ~/.ssh/authorized_keys of the backup user on the server.')));
			line.after(box);
			showWhen(form, ['sftp_hostkey'], current => current.type === 'sftp');
			form.addEventListener('change', () => { box.hidden = form.querySelector('[name="type"]').value !== 'sftp'; });
			box.hidden = row.type !== 'sftp';
		}
	}

	function browse(row, name) {
		editorDialog({host: target, signal}, body => {
			body.append(el('h2', message('Backups on {name}', {name})));
			const list = el('div', message('Loading.'));
			body.append(list);
			run('listRemoteBackups', {id: row.id}).then(({names}) => {
				if (!names.length) {
					list.replaceChildren(emptyState(message('No backups of this firewall were found on the target.')));
					return;
				}
				list.replaceChildren(table([message('File'), message('Actions')], names.map(file => [file, rowActions(
					iconButton('download', message('Download {name}', {name: file}), async () => {
						try { saveFile(await run('downloadRemoteBackup', {id: row.id, name: file})); } catch (error) { list.prepend(banner(serverMessage(error.message), undefined, 'warn')); }
					}),
					iconButton('reset', message('Restore {name}', {name: file}), () => restore(row, file)))])));
			}).catch(error => list.replaceChildren(banner(serverMessage(error.message), undefined, 'warn')));
		});
	}

	function restore(row, file) {
		editorDialog({host: target, signal}, body => {
			const descriptor = operations.restoreRemoteBackup;
			settingsForm(body, {operation: 'restoreRemoteBackup', api, signal, danger: true,
				descriptor: {...descriptor, choiceLabels: {restorearea: Object.fromEntries([['', message('All')],
					...state.areas.map(area => [area.value, message(area.label)])])}},
				values: {restorearea: '', reboot: true}, hidden: {id: () => row.id, name: () => file},
				title: message('Restore {name}', {name: file}), submit: message('Restore Configuration'),
				sections: [{title: message('Restore Backup'), icon: 'reset', fields: ['restorearea', 'reboot'],
					description: message('The file is downloaded, checked and decrypted with the current passphrase.')}],
				saved: receipt => ctx.reload([receipt.message, ...receipt.warnings ?? []].map(serverMessage).join(' '))});
		});
	}
}
