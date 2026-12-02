/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {registerForm} from '../shared/commands.js';
import {message, serverMessage} from '../shared/language.js';
import {button, card, cardFooter, el, errorOutput, hint, labeled, style} from '../shared/ui.js';

const LISTS = [
	['required', 'These must be changed in the 1.2 configuration first'],
	['unsupported', 'Not applied by FreeSense 2.0'],
	['warnings', 'To do after the import'],
	['notes', 'Differences to be aware of'],
];

function section(title, items) {
	const box = card(message(title) + ' (' + items.length + ')');
	const list = el('ul');
	for (const item of items) list.append(el('li', serverMessage(item)));
	box.append(list);
	return box;
}

// Cancel first, the primary button last, in the card's action bar.
function footer(...buttons) {
	const bar = cardFooter();
	bar.dataset.formActions = '';
	bar.append(...buttons);
	return bar;
}

export async function configurationImportPage(content, api, signal) {
	const forms = await api.request('/api/v1/forms', {signal});
	if (signal.aborted) return;
	const check = forms?.operations?.checkConfigurationImport, apply = forms?.operations?.applyConfigurationImport;
	if (!check || !apply) {
		content.append(el('p', message('Importing a configuration requires the right to restore it.')));
		return;
	}
	content.append(el('p', message('Choose a config.xml saved by FreeSense 1.2. It is checked first; nothing changes until you import it.')));
	const choose = el('form'), result = el('div');
	result.setAttribute('aria-live', 'polite');
	const file = el('input');
	file.type = 'file';
	file.name = 'file';
	file.accept = '.xml,text/xml,application/xml';
	labeled(choose, message(check.fields.file.label), file);
	const password = el('input');
	password.type = 'password';
	password.name = 'decrypt_password';
	password.autocomplete = 'new-password';
	labeled(choose, message(check.fields.decrypt_password.label), password);
	const start = style(el('button', message('Check file')), 'button');
	start.type = 'submit';
	choose.append(errorOutput('file'), errorOutput('decrypt_password'), errorOutput(), footer(start));
	const picker = card(message('Configuration file'));
	picker.append(choose);
	content.append(picker, result);
	let uploaded = null;
	let secret = '';
	file.addEventListener('change', () => result.replaceChildren(), {signal});
	registerForm(choose, {descriptor: check, signal, async execute(body) {
		result.replaceChildren();
		const report = await api.request(check.path, {method: check.method, command: 'checkConfigurationImport', body, signal});
		if (signal.aborted) return;
		uploaded = body.get('file');
		secret = password.value;
		show(report);
	}});

	function show(report) {
		result.replaceChildren(el('p', message('Configuration version {version}. Imported sections: {sections}.',
			{version: report.version, sections: report.imported.join(', ')})));
		if (report.blocked) result.append(el('p', serverMessage(report.blocked)));
		for (const [key, title] of LISTS) {
			// A setting that may never be left out is shown once, in its own list.
			const items = key === 'unsupported' ? report.unsupported.filter(item => !report.required.includes(item)) : report[key];
			if (items.length) result.append(section(title, items));
		}
		if (!report.canImport) {
			result.append(el('p', message('This file cannot be imported as it is. Nothing was changed.')));
			return;
		}
		const form = el('form');
		const accept = el('input');
		accept.type = 'checkbox';
		accept.dataset.computed = 'without_unsupported';
		if (report.needsContinue) {
			labeled(form, message('Continue without the listed settings'), accept, {pick: true});
			form.append(hint(message('The settings listed as not applied are left out.')));
		}
		const submit = style(el('button', message('Replace the configuration')), 'button');
		submit.type = 'submit';
		form.append(errorOutput(), footer(button(message('Cancel'), () => result.replaceChildren()), submit));
		const confirm = card(message('Import'));
		confirm.append(form);
		result.append(confirm);
		registerForm(form, {descriptor: {encoding: 'json', fields: report.needsContinue
			? {without_unsupported: {type: 'boolean', required: false}} : {}}, signal,
			computed: report.needsContinue ? {without_unsupported: () => accept.checked} : {},
			confirmation(values) {
				if (report.needsContinue && values.without_unsupported !== true) {
					throw new Error(message('Confirm that the listed settings may be left out.'));
				}
				return message('Replace all settings, including users and passwords, with this file?');
			},
			async execute() {
				const body = new FormData();
				body.append('file', uploaded);
				if (secret) body.append('decrypt_password', secret);
				body.append('digest', report.digest);
				body.append('revision', report.revision);
				body.append('without_unsupported', report.needsContinue ? 'true' : 'false');
				const done = await api.request(apply.path, {method: apply.method, command: 'applyConfigurationImport', body, signal});
				if (!signal.aborted) result.replaceChildren(el('p', serverMessage(done.message)), ...(done.warnings ?? []).map(warning => el('p', serverMessage(warning))));
			}});
	}
}
