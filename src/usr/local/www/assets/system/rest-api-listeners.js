/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > REST API > Listeners. Read only: the API is served by the WebUI listener, which the console menu changes.
import {message} from '../shared/language.js';
import {badge, el, hint, panel} from '../shared/ui.js';
import {table} from '../shared/page-parts.js';

const tones = {active: 'pass', pending: 'info', disabled: 'neutral', 'no-password': 'warn', 'lan-unassigned': 'warn', unavailable: 'block'};
const labels = {active: 'Running', pending: 'Starts at next service start', disabled: 'Disabled on the console', 'no-password': 'Needs an administrator password',
	'lan-unassigned': 'Needs a LAN address', unavailable: 'Unavailable'};

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const state = await api.request('/api/v1/system/rest-api/listeners', {signal});
	if (signal.aborted) return;
	const box = panel(message('Listeners'));
	box.dataset.restApiListeners = '';
	box.append(hint(message('The REST API answers on the WebUI listener. Change its address or port with the console menu.')));
	const rows = state.listeners.map(item => [
		message(item.name),
		badge(message(labels[item.state] ?? item.state), tones[item.state] ?? 'neutral'),
		item.address ? item.address + ':' + item.port : message('Not listening'),
		item.source ?? message('Any'),
		message(item.note),
	]);
	box.append(table([message('Listener'), message('State'), message('Listens on'), message('Allowed from'), message('Note')], rows));
	target.append(box);
	if (state.imported > 0) {
		target.append(el('p', message('{count} extra API listeners from the imported configuration are kept but not served.', {count: state.imported})));
	}
}
