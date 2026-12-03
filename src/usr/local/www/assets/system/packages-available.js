/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > Package Manager > Available Packages. The catalogue of the configured, enabled repositories, searched and paged on the
// appliance (a repository can list tens of thousands of packages). Install opens the Install tab for review; nothing is installed
// from a repository that is not configured here.
import {message} from '../shared/language.js';
import {badge, countLabel, el, emptyState, hint, iconButton, iconLink, labeled, pager, rowActions, toolbar, toolbarFill} from '../shared/ui.js';
import {table} from '../shared/page-parts.js';
import {actionForm, base, installAddress, readFilters, runningNotice, selectFilter, showInformation, writeFilters} from './packages-common.js';

const page = base + '/available';
const defaults = {q: '', repository: '', state: ''};

function stateBadge(row) {
	if (row.state === 'installed') return badge(message('Installed'), 'pass');
	if (row.state === 'update') {
		const item = badge(message('Update available'), 'warn');
		item.title = message('Installed {installed}, available {available}', {installed: row.installedVersion, available: row.version});
		return item;
	}
	return badge(message('Not installed'));
}

function parameters(filters, number) {
	const query = new URLSearchParams();
	for (const [key, value] of Object.entries(filters)) if (value !== '') query.set(key, value);
	if (number > 1) query.set('page', String(number));
	return query.toString();
}

export async function render(ctx) {
	const {target: content, api, signal} = ctx;
	const filters = readFilters(defaults);
	const [first, registry] = await Promise.all([api.request('/api/v1' + page, {signal, query: new URLSearchParams(parameters(filters, 1))}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	if (!first.available) {
		content.append(emptyState(message('The package tools are not available'), message('This system cannot run pkg, so it cannot list packages.')));
		return;
	}
	const operations = registry.operations;
	const notice = runningNotice(first.job);
	if (notice) content.append(notice);
	const toolbarNode = toolbar();
	const search = labeled(toolbarNode, message('Search names and descriptions'), el('input'));
	search.type = 'search';
	search.placeholder = message('Search names and descriptions') + '…';
	search.value = filters.q;
	const repository = selectFilter(toolbarNode, labeled, message('Repository'),
		[['', message('All repositories')], ...first.repositories.map(name => [name, name])], filters.repository);
	const state = selectFilter(toolbarNode, labeled, message('Status'), [['', message('Any status')], ['available', message('Not installed')], ['installed', message('Installed')],
		['update', message('Update available')]], filters.state);
	const count = countLabel(message('package'), message('packages'));
	toolbarNode.append(count, toolbarFill());
	if (operations.refreshPackageRepository) {
		toolbarNode.append(actionForm({descriptor: operations.refreshPackageRepository, command: 'refreshPackageRepository', computed: {repository: () => repository.value},
			label: message('Refresh package lists'), icon: 'refresh', text: true, api, signal, done: () => ctx.navigate(base + '/install', message('The package list is being fetched.'))}));
	}
	const summary = el('div');
	const results = el('div');
	const pages = el('div');
	content.append(toolbarNode, summary, results, pages);
	let serial = 0;
	let number = 1;
	async function load(prefetched) {
		const current = ++serial;
		const wanted = {q: search.value.trim(), repository: repository.value, state: state.value};
		writeFilters(wanted, defaults);
		let data = prefetched;
		try {
			data ??= await api.request('/api/v1' + page, {signal, query: new URLSearchParams(parameters(wanted, number))});
		} catch (error) {
			if (signal.aborted || current !== serial) return;
			throw error;
		}
		if (signal.aborted || current !== serial) return;
		number = data.page;
		count.update(data.total);
		summary.replaceChildren(hint(message('{all} packages offered, {installed} installed, {updates} with an update.', {
			all: data.counts.all, installed: data.counts.installed, updates: data.counts.updates})));
		const rows = data.rows.map(row => {
			const actions = rowActions();
			if (operations.startPackageOperation && row.state === 'available') actions.append(
				iconLink('download', message('Install {name}', {name: row.name}), installAddress('install', row.name, row.repository)));
			if (operations.startPackageOperation && row.state === 'update') actions.append(
				iconLink('refresh', message('Update {name}', {name: row.name}), installAddress('upgrade', row.name, row.repository)));
			actions.append(iconButton('info', message('Information about {name}', {name: row.name}), () => showInformation(content, api, signal, page, row.name, row.repository)));
			return [el('strong', row.name), row.repository, row.version, row.comment, stateBadge(row), actions];
		});
		const none = first.repositories.length === 0 || data.counts.all === 0;
		results.replaceChildren(table([message('Package'), message('Source'), message('Version'), message('Description'), message('Status'), 'Actions'], rows,
			{empty: none ? message('No packages are listed.') : message('No matching packages.'),
			emptyDetail: first.repositories.length === 0
				? message('No Optional Package repository is configured on this system. Add one under Repositories; an installer image from a build that published its Optional Packages configures it.')
				: none ? message('Refresh the package lists, or enable a repository under Repositories.') : message('Change the search or the filters.')}));
		pages.replaceChildren(pager(data.page, data.pages, target => { number = target; load(); }));
	}
	let timer = 0;
	search.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => { number = 1; load(); }, 250); });
	signal.addEventListener('abort', () => clearTimeout(timer), {once: true});
	for (const control of [repository, state]) control.addEventListener('change', () => { number = 1; load(); });
	await load(first);
}
