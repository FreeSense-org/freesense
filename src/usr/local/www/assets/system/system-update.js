/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > Update > System Update. Check the signed release channel, review the release it offers (layers, change lines, restart,
// security), install it as the one background package job (the log is polled from a byte offset) and restart. The release is installed
// into a new boot environment that is used for one boot and must pass a health check; without ZFS the page only notifies.
import {registerForm} from '../shared/commands.js';
import {message} from '../shared/language.js';
import {badge, banner, button, el, emptyState, errorOutput, hint, panel} from '../shared/ui.js';
import {facts, table} from '../shared/page-parts.js';

const endpoint = '/api/v1/system/update';
const interval = 1500;
const ours = new Set(['system-check', 'system-update']);

function link(text, path) {
	const anchor = el('a', text);
	anchor.href = path;
	anchor.dataset.page = '';
	return anchor;
}

function stamp(seconds) {
	if (!seconds) return message('Never');
	const date = new Date(seconds * 1000);
	const pad = value => String(value).padStart(2, '0');
	return date.getFullYear() + '-' + pad(date.getMonth() + 1) + '-' + pad(date.getDate()) + ' ' + pad(date.getHours()) + ':' + pad(date.getMinutes());
}

/** A form with one text button that submits a registered command. */
function commandButton({descriptor, command, label, kind = 'secondary', computed = {}, confirmation, api, signal, done, disabled = false}) {
	const form = el('form');
	const submit = button(label, () => {}, kind);
	submit.type = 'submit';
	form.append(submit, errorOutput());
	registerForm(form, {descriptor, signal, computed, confirmation: confirmation ? () => confirmation : undefined,
		async execute(body) {
			const receipt = await api.request(descriptor.path, {method: descriptor.method, command, body, signal});
			if (!signal.aborted) await done(receipt);
		}});
	submit.disabled = disabled;
	return {form, submit};
}

function summary(state) {
	const installed = state.installedVersion ?? message('Unknown');
	const available = state.availableVersion ?? (state.checkedAt ? installed : message('Not checked yet'));
	return facts([
		[message('Running build'), installed],
		[message('Offered release'), available],
		[message('Update channel'), message(state.channelLabel)],
		[message('Last checked'), stamp(state.checkedAt)],
		[message('Boot environment'), !state.zfs ? message('Not available (UFS): the update cannot be rolled back.')
			: state.automaticBootEnvironments === false ? message('Turned off in Boot Environments > Settings: the update cannot be rolled back.')
			: message('The update is installed into a new boot environment that must pass a health check on its first boot.')]
	]);
}

function releasePanel(state) {
	const release = state.release;
	const head = el('div');
	if (state.security) head.append(badge(message('Security update'), 'warn'), ' ');
	if (state.rebootAfter) head.append(badge(message('Restart required'), 'info'), ' ');
	if (state.rollback) head.append(badge(message('Rollback'), 'warn'), ' ');
	const names = {base: message('Base system'), system: message('FreeSense System'), optional: message('Optional Packages')};
	const output = panel(message('Offered release'));
	output.append(facts([[message('Release'), release.id]]));
	if (head.childNodes.length) output.append(head);
	output.append(table([message('Layer'), message('Digest')], release.layers.map(layer => [names[layer.name] ?? layer.name, layer.digest.slice(0, 16)]),
		{empty: message('The release lists no layers.')}));
	return output;
}

function progress(ctx, first) {
	const {api, signal} = ctx;
	const log = el('pre');
	log.dataset.packageLog = '';
	log.tabIndex = 0;
	log.setAttribute('aria-label', message('Update log'));
	let offset = 0;
	let timer = 0;
	function show(data) {
		if (data.log.text) {
			const atEnd = log.scrollHeight - log.scrollTop - log.clientHeight < 24;
			log.append(data.log.text);
			if (atEnd) log.scrollTop = log.scrollHeight;
		}
		offset = data.log.offset;
		return data.status.state !== 'running';
	}
	async function poll() {
		let data;
		try {
			data = await api.request(endpoint, {signal, query: new URLSearchParams({offset: String(offset)})});
		} catch (error) {
			if (signal.aborted) return;
			timer = setTimeout(poll, interval * 2);
			return;
		}
		if (signal.aborted) return;
		const finished = show(data);
		if (!finished) timer = setTimeout(poll, interval);
		else if (data.log.offset < data.log.size) timer = setTimeout(poll, 0);
		else ctx.reload(data.status.job?.operation === 'system-update' ? message('The update finished.') : undefined);
	}
	signal.addEventListener('abort', () => clearTimeout(timer), {once: true});
	const done = show(first);
	if (!done) timer = setTimeout(poll, interval);
	return log;
}

function statusBanner(state, job) {
	if (state.rebootRequired) return banner(message('Restart required. The update changed the kernel or base system; it is used after the restart.'), undefined, 'warn');
	if (job && state.status.state === 'failed') return banner(message(
		'The last operation failed with status {code}. The log below says why.', {code: state.status.exitCode}), undefined, 'error');
	if (job && state.status.state === 'interrupted') return banner(message('The last operation did not finish. Check for updates before trying again.'), undefined, 'warn');
	if (state.reasons.length) return banner(state.reasons.map(reason => message(reason)).join(' '), undefined, 'error');
	if (state.failure) return banner(message('The release {release} was not installed: {reason}', {release: state.failure.release, reason: state.failure.reason}), undefined, 'error');
	if (state.upToDate) return banner(message('The system is up to date.'), undefined, 'success');
	if (state.release) return banner(message('An update is available.'), undefined, 'info');
	return null;
}

export async function render(ctx) {
	const {target: content, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const operations = registry.operations;
	const job = state.status.job && ours.has(state.status.job.operation) ? state.status.job : null;
	const running = state.status.state === 'running';
	const foreign = running && !job;

	const status = panel(message('System status'));
	status.append(summary(state));
	const note = statusBanner(state, job);
	if (note) status.append(note);
	if (foreign) status.append(banner(message('A package operation is running. Wait until it finishes.'), link(message('Show'), '/system/packages/install'), 'warn'));
	if (state.channel !== 'stable') status.append(hint(message('This system follows the {channel} channel.', {channel: message(state.channelLabel)})));
	const bar = el('div');
	bar.dataset.buttonRow = '';
	if (state.release && !state.upToDate && !state.reasons.length && !state.zfs) {
		status.append(banner(message('Automatic update needs ZFS; use the console recovery or reinstall.'), undefined, 'warn'));
	} else if (state.release && !state.upToDate && !state.reasons.length && state.automaticBootEnvironments === false) {
		status.append(banner(message('Automatic boot environments are turned off in Boot Environments > Settings. Turn them on to update.'), undefined, 'warn'));
	}
	if (operations.checkSystemUpdate) {
		bar.append(commandButton({descriptor: operations.checkSystemUpdate, command: 'checkSystemUpdate', label: message('Check for updates'), api, signal,
			disabled: running, done: () => ctx.reload(message('Checking for updates.'))}).form);
	}
	if (operations.startSystemUpdate && state.installable && state.automaticBootEnvironments !== false) {
		bar.append(commandButton({descriptor: operations.startSystemUpdate, command: 'startSystemUpdate', label: message('Update now'), kind: '', api, signal,
			disabled: running, confirmation: message('Install the update now? Do not switch the appliance off while it runs.'),
			done: () => ctx.reload(message('The update started.'))}).form);
	}
	if (operations.rebootSystem && state.rebootRequired) {
		bar.append(commandButton({descriptor: operations.rebootSystem, command: 'rebootSystem', label: message('Restart now'), kind: 'danger', api, signal,
			disabled: running, confirmation: message('Restart the appliance now? Connections are dropped until it is back.'),
			done: () => ctx.reload(message('The appliance is restarting.'))}).form);
	}
	status.append(bar);
	content.append(status);

	if (state.notes.length) {
		const news = panel(message('What is new'));
		const list = el('ul');
		for (const item of state.notes) list.append(el('li', item));
		news.append(list);
		content.append(news);
	}
	if (state.release && !state.upToDate) {
		content.append(releasePanel(state));
	} else if (!state.release && !state.reasons.length) {
		content.append(emptyState(message('No update information yet.'), message('Check for updates to read the signed release channel.')));
	}
	if (job) {
		const output = panel(job.operation === 'system-update' ? message('Update progress') : message('Check progress'));
		output.append(badge(running ? message('Running') : {succeeded: message('Finished'), failed: message('Failed'), interrupted: message('Interrupted')}[state.status.state],
			running ? 'info' : state.status.state === 'succeeded' ? 'pass' : state.status.state === 'failed' ? 'block' : 'warn'));
		if (job.bootEnvironment) output.append(' ', hint(message('Boot environment: {name}', {name: job.bootEnvironment})));
		output.append(progress(ctx, state));
		content.append(output);
	}
}
