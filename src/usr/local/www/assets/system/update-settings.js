/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > Update > Update Settings. The update policy: when this firewall checks for a release, what it does with one (tell,
// or install inside a maintenance window) and which channel it follows. The page also shows the state of the last check and has
// the two manual actions, Check now and Install now; a restart is its own confirmed step and never happens by itself outside
// the window. Saving stores the policy only; the scheduler (freesense-update-check) reads it.
import {registerForm} from '../shared/commands.js';
import {settingsForm, withHelp} from '../shared/settings-form.js';
import {formatDateTime, message} from '../shared/language.js';
import {icon} from '../shared/icons.js';
import {banner, button, el, errorOutput, hint, labeled, pageStatus, statusPill, style} from '../shared/ui.js';
import {facts} from '../shared/page-parts.js';

const endpoint = '/api/v1/system/update/settings';
const systemEndpoint = '/api/v1/system/update';

const help = {
	check_interval: 'How often this firewall asks its channel for a newer release.',
	check_day: 'Weekly: the day of the week. Monthly: the day of the month, 1 to 28.',
	check_time: 'Time of day on this firewall.',
	behaviour: 'What happens after a check finds a newer release.',
	security_auto: 'Releases marked as security updates install inside the window, whatever is chosen above.',
	window_start: 'Automatic installs and restarts happen only between these two times.',
	window_end: 'A window that ends before it starts runs over midnight.',
	channel: 'The release channel this firewall follows.',
};

// The weekday names are written out so that the language catalogues cover them.
const weekdays = () => [message('Sunday'), message('Monday'), message('Tuesday'), message('Wednesday'), message('Thursday'), message('Friday'), message('Saturday')];

// The day of the check: a weekday for a weekly check, a day of the month (1 to 28) for a monthly one, and no control otherwise.
function dayEditor(initial, mode) {
	const day = {mode, select: null, label: null, row: null};
	const editor = (value, spec, name) => {
		const select = el('select');
		select.dataset.computed = name;
		const holder = el('div');
		labeled(holder, spec.label, select);
		day.select = select;
		day.row = holder.firstElementChild;
		day.label = day.row.querySelector('label');
		day.fill(Number(value));
		return {group: day.row, read: () => Number(select.value)};
	};
	day.fill = value => {
		const weekly = day.mode === 'weekly';
		day.select.replaceChildren(...(weekly ? weekdays().map((name, index) => new Option(name, String(index)))
			: Array.from({length: 28}, (_, index) => new Option(String(index + 1), String(index + 1)))));
		day.select.value = String(weekly ? (value >= 0 && value <= 6 ? value : 0) : (value >= 1 && value <= 28 ? value : 1));
		day.label.textContent = message(weekly ? 'Day of the week' : 'Day of the month');
	};
	return {day, editor, initial};
}

// A form with one button that submits a registered command with no input.
function commandForm({descriptor, command, label, iconName, kind = 'secondary', api, signal, done, disabled = false}) {
	const form = el('form');
	const submit = kind === 'primary' ? style(el('button', label), 'button') : button(label, undefined, kind);
	submit.type = 'submit';
	submit.prepend(icon(iconName), ' ');
	form.append(submit, errorOutput());
	registerForm(form, {descriptor, signal, computed: {}, async execute(body) {
		const receipt = await api.request(descriptor.path, {method: descriptor.method, command, body, signal});
		if (!signal.aborted) await done(receipt);
	}});
	submit.disabled = disabled;
	return {form, submit};
}

function checkedText(status) {
	return status.checkedAt ? formatDateTime(status.checkedAt) : message('Never');
}

function pill(status) {
	if (status.refusal) return statusPill(message('Update refused'), 'warn');
	if (status.offered) return statusPill(message('Update available'), 'warn');
	return status.checkedAt ? statusPill(message('Up to date'), 'pass') : statusPill(message('Not checked yet'), 'neutral');
}

export async function render(ctx) {
	const {target: content, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const operations = registry.operations ?? {};
	const status = state.status;
	const done = text => ctx.reload(message(text));

	// Header: the state of the last check and the one primary manual action. Check now starts the same background check as
	// System > Update > System Update (the web request cannot write the updater's state), waits for it and shows the result.
	let checking = null;
	const check = operations.checkSystemUpdate ? commandForm({descriptor: operations.checkSystemUpdate, command: 'checkSystemUpdate', label: message('Check now'),
		iconName: 'refresh', api, signal, done: async () => {
			checking.submit.disabled = true;
			checking.submit.lastChild.textContent = message('Checking for updates.');
			let outcome = 'The check is finished.';
			for (let wait = 0; wait < 180 && !signal.aborted; wait++) {
				await new Promise(resolve => setTimeout(resolve, 1000));
				if (signal.aborted) return;
				const job = await api.request(systemEndpoint, {signal}).catch(() => null);
				if (job && job.status.state !== 'running') {
					if (job.status.state !== 'succeeded') outcome = 'The check failed. System Update shows the log.';
					break;
				}
			}
			if (!signal.aborted) done(outcome);
		}}) : undefined;
	checking = check;
	pageStatus(signal, {status: pill(status), action: check?.form});

	content.append(facts([
		[message('Installed version'), status.current ?? state.version ?? message('Unknown')],
		[message('Release channel'), message(state.channelLabel)],
		[message('Last check'), checkedText(status)],
		[message('Next check'), state.nextCheck ? formatDateTime(state.nextCheck) : message('Not scheduled')],
	]));
	if (status.refusal) content.append(banner(message(status.refusal), undefined, 'warn'));
	if (status.offered) {
		const install = operations.installUpdateNow ? commandForm({descriptor: operations.installUpdateNow, command: 'installUpdateNow',
			label: message('Install now'), iconName: 'install', kind: 'primary', api, signal, disabled: Boolean(status.installBlocker),
			done: () => done('The update is installed.')}).form : undefined;
		content.append(banner(message('Release {release} is available.', {release: status.offered}), install, 'info'));
		if (status.installBlocker) content.append(hint(message(status.installBlocker)));
		else if (status.rebootRequired) content.append(hint(message('This release needs a restart after it is installed.')));
	}
	if (status.rebootPending && operations.rebootSystem) {
		const restart = commandForm({descriptor: operations.rebootSystem, command: 'rebootSystem', label: message('Restart now'), iconName: 'power', kind: 'danger',
			api, signal, done: () => done('The appliance is restarting.')}).form;
		content.append(banner(message('An installed update waits for a restart.'), restart, 'warn'));
	}

	const descriptor = operations.saveUpdateSettings;
	if (!descriptor) {
		content.append(hint(message('Your key does not allow changing the update settings.')));
		return;
	}
	const offered = new Set(state.choices.map(choice => choice.value));
	const channel = descriptor.fields.channel;
	const shown = withHelp({...descriptor, fields: {...descriptor.fields, channel: {...channel, choices: channel.choices.filter(value => offered.has(value))}}}, help);
	const {day, editor} = dayEditor(state.check_day, state.check_interval);
	const notice = style(el('p'), 'notice');
	notice.setAttribute('role', 'status');
	const showWarning = value => {
		const text = state.warnings?.[value];
		notice.hidden = !text;
		notice.textContent = text ? message(text) : '';
	};
	showWarning(state.channel);
	const {form} = settingsForm(content, {operation: 'saveUpdateSettings', descriptor: shown, values: state, title: message('Update policy'), submit: message('Save'), api, signal,
		saved: () => ctx.reload(message('Update settings saved.')), saveWhenChanged: true, accordion: 'system-update-settings',
		fieldEditors: {byName: {check_day: editor}},
		sections: [
			{title: message('Check'), icon: 'time', description: message('When this firewall looks for a newer release.'),
				fields: ['check_interval', 'check_day', 'check_time']},
			{title: message('When an update is found'), icon: 'updates', description: message('Tell me, or install in the maintenance window.'),
				fields: ['behaviour', 'security_auto', 'window_start', 'window_end']},
			{title: message('Release channel'), icon: 'repository', description: message('Which releases this firewall follows.'), fields: ['channel']},
		]});
	form.querySelector('[name="channel"], [data-computed="channel"]')?.closest('[data-field]')?.after(notice);

	// Rows that do not apply to the current choice are hidden; their values are still saved.
	const field = name => form.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');
	const row = name => field(name)?.closest('[data-field]');
	const sync = () => {
		const interval = field('check_interval').value;
		const behaviour = field('behaviour').value;
		day.mode = interval === 'monthly' ? 'monthly' : 'weekly';
		if (interval === 'weekly' || interval === 'monthly') {
			const current = Number(day.select.value);
			if (day.rendered !== day.mode) { day.fill(current); day.rendered = day.mode; }
		}
		day.row.hidden = !(interval === 'weekly' || interval === 'monthly');
		row('check_time').hidden = interval === 'off';
		row('security_auto').hidden = behaviour === 'install';
		const windowed = behaviour === 'install' || field('security_auto').checked;
		row('window_start').hidden = row('window_end').hidden = !windowed;
	};
	day.rendered = day.mode;
	form.addEventListener('change', event => {
		if (event.target === field('channel')) showWarning(event.target.value);
		sync();
	});
	sync();
}
