/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > CARP: the CARP addresses and their state, persistent maintenance mode, temporarily disabling CARP, the demotion
// counter and the state synchronization host IDs (pinned status_carp.php).
import {registerForm} from '../shared/commands.js';
import {badge, button, el, style} from '../shared/ui.js';
import {facts, table} from '../shared/page-parts.js';
import {message} from '../shared/language.js';

const states = {MASTER: ['Master', 'success'], BACKUP: ['Backup', 'info'], INIT: ['Init', 'warning'], DISABLED: ['Disabled', 'neutral']};

function action(ctx, state, registry, operation, label, values, question, done) {
	const descriptor = registry.operations[operation];
	if (!descriptor) return null;
	const form = el('form'), submit = el('button', message(label));
	submit.type = 'submit';
	submit.disabled = true;
	style(submit, 'button.secondary');
	const error = el('p');
	error.dataset.formError = '';
	error.setAttribute('role', 'alert');
	form.append(submit, error);
	const computed = {revision: () => state.revision};
	for (const [key, value] of Object.entries(values)) computed[key] = () => value;
	registerForm(form, {descriptor, signal: ctx.signal, computed, ...(question ? {confirmation: () => message(question)} : {}),
		async execute(body) {
			await ctx.api.request(descriptor.path, {method: descriptor.method, command: operation, body, signal: ctx.signal});
			// The nodes elect a new master about three advertisements later: reading at once shows the old roles.
			await new Promise(resolve => setTimeout(resolve, 3500));
			if (!ctx.signal.aborted) await ctx.reload(message(done));
		}});
	return form;
}

export async function render(ctx) {
	const {api, signal, target} = ctx;
	const [state, registry] = await Promise.all([api.request('/api/v1' + ctx.def.path, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	if (!state.vips.length) {
		target.append(el('p', message('No CARP virtual IPs yet. Add one to share an address between two firewalls.')));
		return;
	}
	target.append(facts([[message('CARP'), message(state.enabled ? 'Enabled' : 'Disabled')],
		[message('Maintenance mode'), message(state.maintenance ? 'On' : 'Off')], [message('Demotion'), String(state.demotion)]]));
	const buttons = el('div');
	style(buttons, 'actions');
	buttons.append(...[
		action(ctx, state, registry, 'setCarpEnabled', state.enabled ? 'Temporarily disable CARP' : 'Enable CARP', {enabled: !state.enabled},
			state.enabled ? 'Temporarily disable CARP on this node? Its virtual IPs go down and a peer takes over as master.' : null, 'Saved.'),
		action(ctx, state, registry, 'setCarpMaintenance', state.maintenance ? 'Leave maintenance mode' : 'Enter maintenance mode',
			{enabled: !state.maintenance}, state.maintenance ? 'Leave persistent CARP maintenance mode?'
				: 'Enter persistent CARP maintenance mode? This node demotes itself and stays demoted after a reboot.', 'Saved.'),
		state.demotion !== 0 ? action(ctx, state, registry, 'resetCarpDemotion', 'Reset CARP demotion status', {}, null, 'Saved.') : null,
	].filter(Boolean));
	target.append(buttons);
	target.append(table([message('Status'), message('Interface and VHID'), message('Virtual IP address'), message('Description')],
		state.vips.map(row => {
			const [label, tone] = states[row.status] ?? [row.status, 'neutral'];
			return [badge(message(label), tone), row.interface + '@' + row.vhid, [row.address, ...row.aliases].join(', '), row.description];
		}), {sortable: true}));
	target.append(el('h2', message('State synchronization')),
		el('p', state.hostIds.length ? state.hostIds.join(', ') : message('No state creator host IDs found.')));
}
