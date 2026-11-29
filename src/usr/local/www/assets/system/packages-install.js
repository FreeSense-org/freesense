/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > Package Manager > Install. Two states of one page: the review of an operation (pkg's own plan, the reasons it would be
// refused, a confirm button) and the progress of the one background job (status, live log, result). The browser polls the log from a
// byte offset; nothing here runs a command except the confirmed start.
import {message} from '../shared/language.js';
import {badge, banner, el, emptyState, hint} from '../shared/ui.js';
import {table} from '../shared/page-parts.js';
import {actionForm, base, installPath, operationLabel} from './packages-common.js';

const interval = 1500;

function link(text, path) {
	const anchor = el('a', text);
	anchor.href = path;
	anchor.dataset.page = '';
	return anchor;
}

function planTable(plan) {
	const rows = [...plan.new.map(item => [message('Install'), item.name, item.version, item.repository || '-']),
		...plan.changed.map(item => [message('Change'), item.name, item.detail, item.repository || '-']),
		...plan.removed.map(name => [message('Remove'), name, '-', '-'])];
	return table([message('Action'), message('Package'), message('Version'), message('Repository')], rows, {empty: message('pkg lists no changes.')});
}

function review(ctx, data, operations) {
	const {target: content, api, signal} = ctx;
	const item = data.review;
	const title = operationLabel(item.operation) + ' ' + item.name;
	content.append(el('h2', title));
	if (item.repository) content.append(hint(message('Repository: {name}', {name: item.repository})));
	if (!item.ok) {
		content.append(banner(item.reasons.join(' '), undefined, 'error'));
	}
	content.append(planTable(item.plan));
	const bar = el('div');
	bar.dataset.buttonRow = '';
	bar.append(link(message('Cancel'), base));
	if (item.ok && operations.startPackageOperation) {
		const text = item.operation === 'remove' ? message('Remove {name} and the packages listed?', {name: item.name}) : undefined;
		bar.append(actionForm({descriptor: operations.startPackageOperation, command: 'startPackageOperation', text: true,
			computed: {operation: () => item.operation, name: () => item.name, repository: () => item.repository ?? ''},
			label: operationLabel(item.operation), kind: item.operation === 'remove' ? 'danger' : 'secondary', confirmation: text, api, signal,
			done: () => {
				// navigate() keeps the address when only the query differs, and the query is what shows the review.
				history.replaceState(null, '', installPath);
				return ctx.navigate(installPath, message('The package operation started.'));
			}}));
	}
	content.append(bar);
}

function progress(ctx, first) {
	const {target: content, api, signal} = ctx;
	const heading = el('h2');
	const statusLine = el('div');
	const log = el('pre');
	log.dataset.packageLog = '';
	log.tabIndex = 0;
	log.setAttribute('aria-label', message('Package operation log'));
	const result = el('div');
	content.append(heading, statusLine, log, result);
	let offset = 0;
	let timer = 0;
	function show(data) {
		const job = data.status.job;
		heading.textContent = job.package ? operationLabel(job.operation) + ' ' + job.package : operationLabel(job.operation);
		const state = data.status.state;
		const tone = {running: 'info', succeeded: 'pass', service_failed: 'warn', failed: 'block', interrupted: 'warn'}[state];
		const text = {running: message('Running'), succeeded: message('Finished'), service_failed: message('Service not started'), failed: message('Failed'),
			interrupted: message('Interrupted')}[state];
		statusLine.replaceChildren(badge(text, tone), ' ', hint(job.repository ? message('Repository: {name}', {name: job.repository}) : ''));
		if (data.log.text) {
			const atEnd = log.scrollHeight - log.scrollTop - log.clientHeight < 24;
			log.append(data.log.text);
			if (atEnd) log.scrollTop = log.scrollHeight;
		}
		offset = data.log.offset;
		if (state === 'running') return false;
		result.replaceChildren();
		if (state === 'succeeded') result.append(banner(message('The package operation finished.'), undefined, 'success'));
		else if (state === 'service_failed') result.append(banner(message(
			'The package is installed, but these services did not start: {services}. The log above says why.', {
				services: data.status.services.join(', ')}), undefined, 'warn'));
		else if (state === 'failed') result.append(banner(message('The package operation failed with status {code}. The log above says why.', {
			code: data.status.exitCode}), undefined, 'error'));
		else result.append(banner(message('The package operation did not finish. Check the installed packages before trying again.'), undefined, 'warn'));
		const links = el('p');
		links.append(link(message('Installed Packages'), base), ' ', link(message('Available Packages'), base + '/available'));
		result.append(links);
		return true;
	}
	async function poll() {
		let data;
		try {
			data = await api.request('/api/v1' + installPath, {signal, query: new URLSearchParams({offset: String(offset)})});
		} catch (error) {
			if (signal.aborted) return;
			timer = setTimeout(poll, interval * 2);
			return;
		}
		if (signal.aborted) return;
		if (data.status.state === 'idle') return;
		// Whatever the log still held when the job ended is read in one more pass before polling stops.
		const finished = show(data);
		if (!finished) timer = setTimeout(poll, interval);
		else if (data.log.offset < data.log.size) timer = setTimeout(poll, 0);
	}
	signal.addEventListener('abort', () => clearTimeout(timer), {once: true});
	const drained = show(first);
	if (!drained || first.log.offset < first.log.size) timer = setTimeout(poll, drained ? 0 : interval);
}

export async function render(ctx) {
	const {target: content, api, signal} = ctx;
	const query = new URLSearchParams();
	for (const key of ['operation', 'name', 'repository']) if (ctx.query.get(key)) query.set(key, ctx.query.get(key));
	const [data, registry] = await Promise.all([api.request('/api/v1' + installPath, {signal, query}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	if (data.review) {
		review(ctx, data, registry.operations);
		return;
	}
	if (data.status.state === 'idle') {
		content.append(emptyState(message('No package operation has run yet.'), message('Install, update or remove a package from the other tabs. Its progress shows here.'),
			link(message('Available Packages'), base + '/available')));
		return;
	}
	progress(ctx, data);
}
