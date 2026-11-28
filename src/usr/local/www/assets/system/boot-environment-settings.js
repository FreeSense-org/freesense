/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > Boot Environments > Settings (1.2 "Upgrade Protection"): whether System Update installs into a new boot environment,
// whether a first boot that fails its health check rolls back by itself, how many automatic environments are kept and how long the
// first boot has to pass the health check. Saving stores the settings; the next update uses them.
import {settingsForm} from '../shared/settings-form.js';
import {message} from '../shared/language.js';
import {hint} from '../shared/ui.js';

const endpoint = '/api/v1/system/boot-environments/settings';

async function settingsPage(content, api, signal, saved) {
	const [state, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const descriptor = registry.operations.saveBootEnvironmentSettings;
	if (!descriptor) {
		content.append(hint(message('Your key does not allow changing the boot environment settings.')));
		return;
	}
	const sections = [{title: 'Upgrade Protection', icon: 'boot-environment', fields: ['enabled', 'automatic_rollback', 'retention_auto', 'health_timeout'],
		description: 'How System Update protects the running system on ZFS.',
		help: 'With snapshots on, an update is installed into a new boot environment that is used for the next boot only. Its first boot must pass a health check (configuration, packet filter, WebUI) within the health timeout; otherwise the system returns to the previous environment when rollback is on. Automatically created environments beyond the number to keep are removed, oldest first; manual ones are never removed.'}];
	// The pinned 1.2 helper lines (client-side only: the command schema carries no help text).
	const fields = {...descriptor.fields,
		retention_auto: {...descriptor.fields.retention_auto, help: 'Automatically created environments beyond this number are removed, oldest first (1-10).'},
		health_timeout: {...descriptor.fields.health_timeout, help: 'Seconds to wait for a successful first-boot health check (60-900).'}};
	settingsForm(content, {operation: 'saveBootEnvironmentSettings', descriptor: {...descriptor, fields}, values: state, title: message('Settings'), submit: 'Save', api, signal,
		saved: () => saved('Boot environment settings saved.'), sections});
}

export async function render(ctx) {
	await settingsPage(ctx.target, ctx.api, ctx.signal, text => ctx.reload(text));
}
