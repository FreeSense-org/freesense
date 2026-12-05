/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Diagnostics > Halt System (1.2 diag_halt.php): turn the appliance off. It stays off until someone starts it at the machine.
import {registerForm} from '../shared/commands.js';
import {message as t} from '../shared/language.js';
import {banner, el, formActions, panel, style} from '../shared/ui.js';

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const registry = await api.request('/api/v1/forms', {signal});
	const descriptor = registry.operations?.haltAppliance;
	if (signal.aborted) return;
	if (!descriptor) {
		target.append(banner(t('You may not turn this appliance off.'), undefined, 'warn'));
		return;
	}
	const form = el('form');
	form.setAttribute('aria-label', t('Halt System'));
	const box = panel('Turn the appliance off', false, {icon: 'power',
		description: 'It stays off until someone starts it at the machine. Every connection through it ends.'});
	const submit = el('button', t('Halt'));
	submit.type = 'submit';
	style(submit, 'button.danger');
	form.append(box, formActions(submit));
	const status = el('p');
	status.setAttribute('role', 'status');
	target.append(form, status);
	registerForm(form, {descriptor, signal, computed: {confirm: () => true},
		async execute(body) {
			try {
				const receipt = await api.request(descriptor.path, {method: descriptor.method, command: 'haltAppliance', body, signal});
				if (!signal.aborted) status.textContent = t(receipt.message);
			} catch (error) {
				if (typeof error?.status === 'number' || error?.fields) throw error;
				if (!signal.aborted) status.textContent = t('The appliance is shutting down.');
			}
			submit.disabled = true;
		}});
}
