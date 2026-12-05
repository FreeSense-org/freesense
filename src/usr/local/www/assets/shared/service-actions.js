/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Start, stop and restart buttons of one service (Status > Services and the dashboard Services widget). Each button asks first,
// sends the registered controlService command and reports the outcome through `done`.
import {iconButton, rowActions} from './ui.js';
import {message as translated} from './language.js';

const ACTIONS = {
	start: ['play', 'Start {service}', 'Start {service}?'],
	stop: ['stop', 'Stop {service}', 'Stop {service}? Connections that depend on it are interrupted.'],
	restart: ['refresh', 'Restart {service}', 'Restart {service}? Connections that depend on it are interrupted briefly.'],
};

/** The actions a row offers in the state it is in: a stopped service starts, a running one restarts or stops. */
export function offered(row) {
	const actions = row.actions ?? [];
	return Object.keys(ACTIONS).filter(action => actions.includes(action)
		&& (action === 'restart' ? row.state !== 'stopped' && row.state !== 'disabled' : action === 'start' ? row.state !== 'running' : row.state !== 'stopped'));
}

export function serviceActions(row, {descriptor, api, signal, done, only}) {
	const buttons = [];
	if (!descriptor) return rowActions();
	for (const action of offered(row)) {
		if (only && !only.includes(action)) continue;
		const [iconName, label, question] = ACTIONS[action];
		const values = {service: row.name};
		const button = iconButton(iconName, translated(label, values), async () => {
			if (!window.confirm(translated(question, values))) return;
			button.disabled = true;
			let text;
			try {
				await api.request(descriptor.path, {method: descriptor.method, command: 'controlService', body: {service: row.id, action, confirm: true}, signal});
			} catch (error) {
				text = error?.message || translated('The service action failed.');
			}
			if (!signal.aborted) done(text);
			button.disabled = false;
		}, action === 'stop' ? 'danger' : 'secondary');
		buttons.push(button);
	}
	return rowActions(...buttons);
}
