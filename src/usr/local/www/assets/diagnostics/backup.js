/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Diagnostics > Backup & Restore (pinned diag_backup.php): download everything or one area, optionally encrypted, and restore
// either. Options that do not apply to the chosen area are hidden and not sent as set, as the pinned page disabled them.
import {settingsForm, withHelp} from '../shared/settings-form.js';
import {message, serverMessage} from '../shared/language.js';
import {banner, hint, showWhen} from '../shared/ui.js';
import {saveFile} from './backup-file.js';

const endpoint = '/api/v1/diagnostics/backup';
const downloadHelp = {
	backuparea: 'All, or a single part of the configuration.',
	nopackages: 'Do not backup package information.',
	backupdata: 'Captive Portal database and used vouchers, DHCP and DHCPv6 lease databases.',
	backupssh: 'Otherwise SSH clients do not recognize the host keys after a restore.',
	encrypt_password: 'At least 8 characters. Without it the file cannot be restored.',
};
const restoreHelp = {
	reboot: 'The restored settings take effect when the firewall starts again.',
};

const areaLabels = (areas, all) => Object.fromEntries([['', all], ...areas.map(area => [area.value, message(area.label)])]);

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const download = registry.operations?.downloadConfigurationBackup, restore = registry.operations?.restoreConfigurationBackup;
	if (!download || !restore) {
		target.append(hint(message('Your account may view this page but not download or restore backups.')));
		return;
	}
	const narrowed = {...download, fields: {...download.fields, backuparea: {...download.fields.backuparea,
		choices: ['', ...state.present.map(area => area.value)]}}, choiceLabels: {backuparea: areaLabels(state.present, message('All'))}};
	const downloads = document.createElement('div'), restores = document.createElement('div'), result = document.createElement('div');
	result.setAttribute('aria-live', 'polite');
	restores.className = 'mt-9';
	target.append(result, downloads, restores);

	settingsForm(downloads, {operation: 'downloadConfigurationBackup', descriptor: withHelp(narrowed, downloadHelp), api, signal,
		values: {backuparea: '', nopackages: false, backupdata: false, backupssh: true, encrypt: false, encrypt_password: '', encrypt_password_confirm: ''},
		title: message('Back up configuration'), submit: message('Download configuration as XML'),
		sections: [{title: message('Back up configuration'), icon: 'download', fields: ['backuparea', 'nopackages', 'backupdata', 'backupssh',
			'encrypt', 'encrypt_password', 'encrypt_password_confirm']}],
		saved: receipt => saveFile(receipt)});
	// The panel heading names each form; the form's own heading would repeat it.
	downloads.querySelector('section > h2').hidden = true;
	const first = downloads.querySelector('form');
	const area = first.querySelector('[name="backuparea"]');
	const extra = new Set(['', ...state.present.filter(item => item.extra).map(item => item.value)]);
	showWhen(first, ['nopackages', 'backupssh'], values => values.backuparea === '');
	showWhen(first, ['backupdata'], values => extra.has(values.backuparea));
	showWhen(first, ['encrypt_password', 'encrypt_password_confirm'], values => values.encrypt === true);
	const box = name => first.querySelector('[data-computed="' + name + '"], [name="' + name + '"]');
	area.addEventListener('change', () => {
		box('nopackages').checked = false;
		box('backupssh').checked = area.value === '';
		if (!extra.has(area.value)) box('backupdata').checked = false;
	});

	settingsForm(restores, {operation: 'restoreConfigurationBackup', api, signal,
		descriptor: withHelp({...restore, choiceLabels: {restorearea: areaLabels(state.areas, message('All'))}}, restoreHelp),
		values: {restorearea: '', decrypt: false, decrypt_password: '', reboot: true},
		title: message('Restore Backup'), submit: message('Restore Configuration'), danger: true,
		sections: [{title: message('Restore Backup'), icon: 'reset', fields: ['restorearea', 'conffile', 'decrypt', 'decrypt_password', 'reboot'],
			description: message('A full restore replaces users and passwords too. A FreeSense 1.2 file goes through Import 1.2.')}],
		saved: receipt => {
			result.replaceChildren(banner(serverMessage(receipt.message), undefined, receipt.rebooting ? 'warn' : 'info'),
				...(receipt.warnings ?? []).map(text => banner(serverMessage(text), undefined, 'warn')));
			result.scrollIntoView({block: 'nearest'});
		}});
	restores.querySelector('section > h2').hidden = true;
	const consent = registry.operations?.saveFleetBackupConsent;
	if (state.fleetBackup && consent) {
		const box = document.createElement('div');
		target.append(box);
		settingsForm(box, {operation:'saveFleetBackupConsent', descriptor:consent, api, signal,
			title:message('Fleet controller backup access'), submit:message('Save Fleet backup permission'),
			values:state.fleetBackup, sections:[{title:message('Fleet controller backup access'), fields:['enabled'],
				description:message('Controller {controller} can retrieve a restorable configuration over managed Fleet connections when enabled.', {controller:state.fleetBackup.controller})}],
			saved:async () => { target.replaceChildren(); await render(ctx); }});
	}
	// Two separate actions on one page, not one page Save: neither bar floats over the other form.
	for (const bar of target.querySelectorAll('form > [data-form-actions]')) bar.dataset.bare = '';
	showWhen(restores.querySelector('form'), ['decrypt_password'], values => values.decrypt === true);
}
