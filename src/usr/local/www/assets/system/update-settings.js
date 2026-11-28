/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > Update > Settings. The release channel the system follows and the dashboard update check. The page stores and
// validates the settings and shows what this system runs; it never starts an update.
import {settingsForm} from '../shared/settings-form.js';
import {message} from '../shared/language.js';
import {el, hint, style} from '../shared/ui.js';
import {facts} from '../shared/page-parts.js';

const endpoint = '/api/v1/system/update/settings';
const warnings = {
	testing: 'Testing installs nightly builds of the next Stable patch before it is released. Use it on test systems only. Once that patch is released on Stable, this system can return to the Stable branch.',
	devel: 'Development builds are experimental and unsupported. Use them on test systems only.'
};

async function updatePage(content, api, signal, saved) {
	const [state, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	content.append(facts([[message('Installed version'), state.version ?? message('Unknown')], [message('Current branch'), message(state.channelLabel)]]));
	const notice = style(el('p'), 'notice');
	notice.setAttribute('role', 'status');
	content.append(notice);
	const showWarning = channel => {
		const text = warnings[channel];
		notice.hidden = !text;
		notice.textContent = text ? message(text) : '';
	};
	showWarning(state.fwbranch);
	const descriptor = registry.operations.saveUpdateSettings;
	if (!descriptor) {
		content.append(hint(message('Your key does not allow changing the update settings.')));
		return;
	}
	const sections = [
		{title: 'Firmware Branch', fields: ['fwbranch'],
			help: 'Please select the branch from which to update the system firmware. Testing and the development version are for test systems; use them at your own risk!'},
		{title: 'Update Settings', fields: ['disablecheck']}
	];
	const offered = new Set(state.choices.map(choice => choice.value));
	const shown = {...descriptor, fields: {...descriptor.fields, fwbranch: {...descriptor.fields.fwbranch,
		choices: descriptor.fields.fwbranch.choices.filter(value => offered.has(value))}}};
	settingsForm(content, {operation: 'saveUpdateSettings', descriptor: shown, values: state, title: message('Settings'), submit: 'Save', api, signal,
		saved: () => saved('Update settings saved.'), sections});
	content.querySelector('[name="fwbranch"], [data-computed="fwbranch"]')?.addEventListener('change', event => showWarning(event.target.value));
}

export async function render(ctx) {
	await updatePage(ctx.target, ctx.api, ctx.signal, text => ctx.reload(text));
}
