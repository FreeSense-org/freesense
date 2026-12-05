/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > Wireless: per wireless interface the access points and ad-hoc peers it hears, the stations associated with it, and Rescan.
import {registerForm} from '../shared/commands.js';
import {el, style} from '../shared/ui.js';
import {facts, table} from '../shared/page-parts.js';
import {message} from '../shared/language.js';

const modes = {bss: 'Infrastructure (BSS)', adhoc: 'Ad-hoc (IBSS)', hostap: 'Access Point'};

function rescan(ctx, registry, interfaceState) {
	const descriptor = registry.operations.rescanWireless;
	if (!descriptor) return null;
	const form = el('form'), submit = el('button', message('Rescan'));
	submit.type = 'submit';
	submit.disabled = true;
	style(submit, 'button.secondary');
	const error = el('p');
	error.dataset.formError = '';
	error.setAttribute('role', 'alert');
	form.append(submit, error);
	registerForm(form, {descriptor, signal: ctx.signal, computed: {role: () => interfaceState.role},
		async execute(body) {
			await ctx.api.request(descriptor.path, {method: descriptor.method, command: 'rescanWireless', body, signal: ctx.signal});
			// The scan takes a few seconds; the list is read again after it.
			await new Promise(resolve => setTimeout(resolve, 4000));
			if (!ctx.signal.aborted) await ctx.reload(message('Scan finished.'));
		}});
	return form;
}

export async function render(ctx) {
	const {api, signal, target} = ctx;
	const query = ctx.query.get('if');
	const [state, registry] = await Promise.all([api.request('/api/v1' + ctx.def.path, {signal, ...(query ? {query: new URLSearchParams({if: query})} : {})}),
		api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	if (!state.interfaces.length) {
		target.append(el('p', message('No wireless interface is enabled. Assign a wireless clone (Interfaces > Wireless) and enable it first.')));
		return;
	}
	for (const item of state.interfaces) {
		const section = el('section');
		section.append(el('h2', item.label + ' (' + item.device + ')'),
			facts([[message('Mode'), message(modes[item.mode] ?? item.mode)], [message('SSID'), item.ssid || message('None')],
				[message('Channel'), item.channel === '0' ? message('Auto') : item.channel]]));
		if (item.problem) section.append(el('p', message(item.problem)));
		const button = rescan(ctx, registry, item);
		if (button) section.append(button);
		section.append(el('h3', message('Nearby access points or ad-hoc peers')),
			table([message('SSID'), message('BSSID'), message('Channel'), message('Rate'), message('Signal / noise'), message('Interval'), message('Capabilities')],
				item.aps.map(row => [row.ssid, row.bssid, row.channel, row.rate, row.rssi, row.interval, row.capabilities]),
				{sortable: true, empty: message('No networks found.')}));
		if (item.mode === 'hostap' || item.stations.length) {
			section.append(el('h3', message('Associated stations')),
				table([message('Address'), message('AID'), message('Channel'), message('Rate'), message('Signal'), message('Idle'), message('Capabilities'), message('Flags')],
					item.stations.map(row => [row.address, row.aid, row.channel, row.rate, row.rssi, row.idle, row.capabilities, row.flags]),
					{sortable: true, empty: message('No stations are associated.')}));
		}
		target.append(section);
	}
}
