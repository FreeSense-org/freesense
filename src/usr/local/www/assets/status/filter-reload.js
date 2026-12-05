/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > Filter Reload (1.2 status_filter_reload.php): load the saved firewall configuration into the running packet filter
// again and see whether the running filter matches it.
import {registerForm} from '../shared/commands.js';
import {message as t} from '../shared/language.js';
import {badge, banner, el, formActions, panel, style} from '../shared/ui.js';
import {facts} from '../shared/page-parts.js';

const endpoint = '/api/v1/status/filter-reload';

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [data, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	const descriptor = registry.operations?.reloadFilter;
	if (signal.aborted) return;
	if (!data.available) target.append(banner(t('The state of the packet filter could not be read.'), undefined, 'warn'));
	if (data.pending) target.append(banner(t('A firewall change is still being loaded. Reload the filter after it finishes.'), undefined, 'info'));
	if (data.available && !data.compiled) target.append(banner(t('The saved configuration does not compile, so it cannot be loaded.'), undefined, 'error'));
	const state = panel('Packet filter', false, {icon: 'firewall', description: 'Whether the running rules are the saved ones.'});
	const matches = data.matches ? badge(t('Matches the saved configuration'), 'pass') : badge(t(data.enabled ? 'Differs from the saved configuration' : 'The packet filter is disabled'), 'warn');
	state.append(matches, facts([[t('Saved configuration'), data.configured ?? t('Unknown')], [t('Running rules'), data.active ?? t('Unknown')]]));
	target.append(state);
	if (!descriptor) return;
	const form = el('form');
	form.setAttribute('aria-label', t('Reload filter'));
	const submit = el('button', t('Reload filter'));
	submit.type = 'submit';
	style(submit, 'button');
	submit.disabled = data.available && !data.compiled;
	form.append(formActions(submit));
	target.append(form);
	registerForm(form, {descriptor, signal, computed: {},
		async execute(body) {
			const receipt = await api.request(descriptor.path, {method: descriptor.method, command: 'reloadFilter', body, signal});
			if (!signal.aborted) await ctx.reload(t(receipt.message));
		}});
	submit.disabled = data.available && !data.compiled;
}
