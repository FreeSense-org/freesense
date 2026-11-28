/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// The 1.2 "Apply Changes" box: shown at the top of a page while the saved configuration differs from the loaded firewall
// policy. Applying activates the reviewed candidate; a refused load keeps the running rules and says why.
import {button, el} from './ui.js';
import {message as translated} from './language.js';

export async function applyChanges(content, {operations, operation, api, signal, applied}) {
	const descriptor = operations?.[operation];
	if (!descriptor) return;
	const send = body => api.request(descriptor.path, {method: descriptor.method, command: operation, body, signal});
	const box = el('div');
	box.className = 'fs-apply-changes alert alert-warning';
	box.setAttribute('role', 'status');
	box.hidden = true;
	content.prepend(box);
	let state;
	try {
		state = await send({action: 'status'});
	} catch {
		return;
	}
	if (signal.aborted || !state?.changed) return;
	const text = el('span', state.error
		? translated('The saved configuration cannot be applied: {reason}', {reason: state.error})
		: translated('The firewall configuration has been changed. The changes must be applied for them to take effect.'));
	box.append(text);
	if (!state.error) {
		const apply = button(translated('Apply Changes'), async () => {
			apply.disabled = true;
			text.textContent = translated('Applying the changes…');
			try {
				const result = await send({action: 'apply', sha: state.sha ?? ''});
				box.className = 'fs-apply-changes alert alert-success';
				text.textContent = result.message;
				apply.remove();
				applied?.(result);
			} catch (error) {
				box.className = 'fs-apply-changes alert alert-danger';
				text.textContent = error.message || translated('The changes could not be applied.');
				apply.disabled = false;
			}
		}, '');
		box.append(' ', apply);
	}
	box.hidden = false;
}
