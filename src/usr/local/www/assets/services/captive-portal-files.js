/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > Captive Portal > File Manager (1.2 services_captiveportal_filemanager.php): files the portal serves, 1 MiB in all.
import {message as t} from '../shared/language.js';
import {recordList} from '../shared/record-list.js';
import {editorDialog, rowCommand, settingsForm} from '../shared/settings-form.js';
import {button, el, hint} from '../shared/ui.js';
import {loadZone} from './captive-portal-common.js';

const PAGE = '/services/captive-portal/files';
const size = bytes => bytes < 1024 ? bytes + ' B' : (bytes / 1024).toFixed(1) + ' KiB';

export async function render(ctx) {
	const loaded = await loadZone(ctx, PAGE);
	if (!loaded) return;
	const {data, operations, done} = loaded;
	const {target: content, api, signal} = ctx;
	const zone = data.zone;
	const upload = () => editorDialog({host: content, signal}, body => {
		const descriptor = operations.uploadCaptivePortalFile;
		const fields = {...descriptor.fields, file: {...descriptor.fields.file,
			help: 'Stored with the "captiveportal-" prefix unless it is favicon.ico. Use it in pages as <img src="captiveportal-name.jpg">.'}};
		settingsForm(body, {operation: 'uploadCaptivePortalFile', descriptor: {...descriptor, fields}, values: {revision: data.revision},
			title: t('Upload file'), submit: t('Upload'), api, signal, hidden: {zone: () => zone}, saved: done,
			sections: [{title: t('File'), icon: 'install', fields: ['file']}]});
	});
	recordList(content, {
		signal, rows: data.rows,
		buttons: operations.uploadCaptivePortalFile ? [button(t('Upload file'), upload, '')] : [],
		search: t('Search files'), noun: t('file'), nouns: t('files'), empty: t('No files uploaded yet.'),
		text: row => row.name,
		columns: [
			{title: t('Name'), cell: row => el('code', row.name)},
			{title: t('Size'), num: true, cell: row => size(row.size)},
		],
		actions: row => operations.removeCaptivePortalFile ? [rowCommand({icon: 'delete', label: t('Delete {name}', {name: row.name}),
			command: 'removeCaptivePortalFile', descriptor: operations.removeCaptivePortalFile, values: {zone, revision: data.revision, name: row.name},
			danger: true, confirmation: t('Delete {name}?', {name: row.name}), api, signal, done})] : [],
	});
	const note = hint(t('{free} of {total} free. Files named *.php are served as downloads and are never run.', {free: size(data.remaining), total: size(data.total)}));
	note.classList.add('mt-5');
	content.append(note);
}
