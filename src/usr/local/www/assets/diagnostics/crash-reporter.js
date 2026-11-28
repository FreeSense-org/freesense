/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Diagnostics > Crash Reporter. The PHP error log and the kernel crash files kept on this appliance: list, download one file,
// delete one file or all of them. Nothing is uploaded and no dump contents are shown on the page.
import {registerForm} from '../shared/commands.js';
import {message} from '../shared/language.js';
import {button, el, errorOutput, hint, style} from '../shared/ui.js';
import {table} from '../shared/page-parts.js';

const endpoint = '/api/v1/diagnostics/crash-reporter';

const size = bytes => bytes < 1024 ? bytes + ' B' : bytes < 1048576 ? (bytes / 1024).toFixed(1) + ' KiB' : (bytes / 1048576).toFixed(1) + ' MiB';
const pad = value => String(value).padStart(2, '0');
const moment = seconds => {
	const date = new Date(seconds * 1000);
	return date.getFullYear() + '-' + pad(date.getMonth() + 1) + '-' + pad(date.getDate()) + ' ' + pad(date.getHours()) + ':' + pad(date.getMinutes()) + ':' + pad(date.getSeconds());
};

function deleteForm(label, descriptor, command, computed, confirmation, api, signal, refresh, kind) {
	const form = el('form');
	const submit = el('button', label);
	submit.type = 'submit';
	style(submit, kind, 'button.small');
	form.append(submit, errorOutput());
	registerForm(form, {descriptor, signal, computed, confirmation: () => confirmation,
		async execute(body) {
			await api.request(descriptor.path, {method: descriptor.method, command, body, signal});
			if (!signal.aborted) await refresh('Crash data deleted.');
		}});
	return form;
}

async function save(api, file, signal, failure) {
	failure.textContent = '';
	try {
		const data = await api.request(endpoint + '/file/' + file.id, {signal});
		if (signal.aborted) return;
		const bytes = Uint8Array.from(atob(data.contentBase64), character => character.charCodeAt(0));
		const url = URL.createObjectURL(new Blob([bytes], {type: 'application/octet-stream'}));
		const link = document.createElement('a');
		link.download = data.name;
		link.href = url;
		link.click();
		setTimeout(() => URL.revokeObjectURL(url), 0);
	} catch (error) {
		if (!signal.aborted) failure.textContent = message(error.message);
	}
}

async function crashPage(content, api, signal, refresh) {
	const [state, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const operations = registry.operations;
	if (!state.files.length) {
		content.append(style(el('p', message('No crash data. The firewall has not recorded any PHP errors or kernel crash dumps.')), 'notice'));
		return;
	}
	content.append(style(el('p', message('The firewall has encountered an error') + '. ' + message(
		'Debugging output can be collected to share with FreeSense developers or others providing support or assistance.')
		+ ' ' + message('Inspect the contents to ensure this information is acceptable to disclose before distributing these files.')), 'notice'));
	const failure = errorOutput();
	failure.setAttribute('role', 'alert');
	const rows = state.files.map(file => {
		const name = el('div');
		name.append(file.name);
		if (!file.readable) name.append(hint(message('Too large to download here. Copy it from the appliance console instead.')));
		const actions = el('div');
		style(actions, 'actions');
		if (file.readable) {
			const download = button(message('Download'), () => save(api, file, signal, failure));
			download.setAttribute('aria-label', message('Download') + ' ' + file.name);
			actions.append(download);
		}
		if (operations.deleteCrashFile) {
			const remove = deleteForm(message('Delete'), operations.deleteCrashFile, 'deleteCrashFile', {id: () => file.id},
				message('Delete this file? The PHP error log is emptied instead of removed.'), api, signal, refresh, 'button.secondary');
			remove.querySelector('button').setAttribute('aria-label', message('Delete') + ' ' + file.name);
			actions.append(remove);
		}
		return [file.type === 'php' ? message('PHP errors') : message('Crash dump'), name, size(file.size), moment(file.mtime), actions];
	});
	content.append(el('h2', message('Debugging files')),
		table([message('Type'), message('File'), message('Size'), message('Modified'), message('Actions')], rows), failure);
	if (operations.deleteCrashData) {
		content.append(deleteForm(message('Delete crash data'), operations.deleteCrashData, 'deleteCrashData', {revision: () => state.revision},
			message('Delete the crash report data? The crash files are removed and the PHP error log is emptied.'), api, signal, refresh, 'button.danger'));
	}
	content.append(hint(message('Dump files can contain passwords and keys. Nothing is sent to anyone; downloading is your decision.')));
}

export async function render(ctx) {
	await crashPage(ctx.target, ctx.api, ctx.signal, text => ctx.reload(text));
}
