/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Diagnostics > Reboot (1.2 diag_reboot.php): restart the appliance, normally or without the firmware (reroot). The browser asks
// first; the connection drops until the appliance is back.
import {registerForm} from '../shared/commands.js';
import {message as t} from '../shared/language.js';
import {banner, choices, el, formActions, labeled, note, panel, style} from '../shared/ui.js';

const endpoint = '/api/v1/diagnostics/reboot';
const LABELS = {normal: 'Normal reboot', reroot: 'Reboot without the firmware (reroot)'};

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [data, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	const descriptor = registry.operations?.rebootAppliance;
	if (signal.aborted) return;
	if (!descriptor) {
		target.append(banner(t('You may not restart this appliance.'), undefined, 'warn'));
		return;
	}
	const form = el('form');
	form.setAttribute('aria-label', t('Reboot'));
	const box = panel('Reboot the appliance', false, {icon: 'power',
		description: 'All connections are dropped until the appliance is back. Plan for a few minutes without network access.'});
	const mode = labeled(box, t('Restart mode'), choices({choices: data.modes}, 'normal', Object.fromEntries(data.modes.map(name => [name, t(LABELS[name] ?? name)]))));
	mode.name = 'mode';
	box.append(note('Reroot restarts FreeBSD without going through the firmware again. It is quicker and keeps the console attached.'));
	const submit = el('button', t('Reboot'));
	submit.type = 'submit';
	style(submit, 'button.danger');
	form.append(box, formActions(submit));
	const status = el('p');
	status.setAttribute('role', 'status');
	target.append(form, status);
	registerForm(form, {descriptor, signal, computed: {confirm: () => true},
		async execute(body) {
			try {
				const receipt = await api.request(descriptor.path, {method: descriptor.method, command: 'rebootAppliance', body, signal});
				if (!signal.aborted) status.textContent = t(receipt.message);
			} catch (error) {
				// The restart can cut the connection that carries this very answer.
				if (typeof error?.status === 'number' || error?.fields) throw error;
				if (!signal.aborted) status.textContent = t('The appliance is restarting.');
			}
			submit.disabled = true;
		}});
}
