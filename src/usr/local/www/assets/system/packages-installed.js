/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > Package Manager > Installed Packages. Every installed package with its source, state against the catalogues, version and
// description; update, reinstall and remove open the Install tab, where pkg's plan is reviewed before anything runs. FreeSense system
// packages are listed for information and change only through System Update.
import {message} from '../shared/language.js';
import {badge, countLabel, el, emptyState, hint, iconButton, iconLink, labeled, pager, rowActions, toolbar, toolbarFill} from '../shared/ui.js';
import {table} from '../shared/page-parts.js';
import {base, installAddress, kindLabel, readFilters, runningNotice, selectFilter, showInformation, statusBadge, writeFilters} from './packages-common.js';

const pageSize = 25;
const defaults = {q: '', kind: 'managed', status: ''};

function versionCell(row) {
	const cell = el('span', row.version);
	if (row.status === 'update' && row.available) cell.append(' → ', el('strong', row.available));
	return cell;
}

function listing(content, state, operations, api, signal) {
	const filters = readFilters(defaults);
	const toolbarNode = toolbar();
	const search = labeled(toolbarNode, message('Search installed packages'), el('input'));
	search.type = 'search';
	search.placeholder = message('Search installed packages') + '…';
	search.value = filters.q;
	const kind = selectFilter(toolbarNode, labeled, message('Show'), [['managed', message('Optional and custom packages')], ['optional', message('Optional packages')],
		['custom', message('Custom repositories')], ['system', message('System packages')], ['all', message('All packages')]], filters.kind);
	const status = selectFilter(toolbarNode, labeled, message('Status'), [['', message('Any status')], ['current', message('Up to date')], ['update', message('Update available')],
		['not_in_repository', message('Not in repository')]], filters.status);
	const count = countLabel(message('package'), message('packages'));
	toolbarNode.append(count, toolbarFill());
	const browse = el('a', message('Available packages'));
	browse.href = base + '/available';
	browse.dataset.page = '';
	toolbarNode.append(browse);
	const results = el('div');
	const pages = el('div');
	content.append(toolbarNode, results, pages);
	let page = 1;
	const canInstall = Boolean(operations.startPackageOperation);
	function display() {
		const term = search.value.toLowerCase().trim();
		writeFilters({q: search.value.trim(), kind: kind.value, status: status.value}, defaults);
		const rows = state.rows.filter(row => (kind.value === 'all' || (kind.value === 'managed' ? row.kind !== 'system' : row.kind === kind.value))
			&& (!status.value || row.status === status.value)
			&& (!term || [row.name, row.comment, row.repository].some(text => text.toLowerCase().includes(term))));
		const last = Math.max(1, Math.ceil(rows.length / pageSize));
		page = Math.min(page, last);
		count.update(rows.length);
		const shown = rows.slice((page - 1) * pageSize, page * pageSize).map(row => {
			const name = el('div');
			name.append(el('strong', row.name));
			name.append(hint(kindLabel(row.kind)));
			const actions = rowActions();
			if (row.manage) {
				actions.append(iconLink('sliders', message('Manage {name}', {name: row.name}), row.manage));
			}
			if (canInstall && row.canUpgrade) actions.append(iconLink('refresh', message('Update {name}', {name: row.name}), installAddress('upgrade', row.name, row.repository)));
			if (canInstall && row.canReinstall) actions.append(iconLink('play', message('Reinstall {name}', {name: row.name}), installAddress('reinstall', row.name, row.repository)));
			actions.append(iconButton('info', message('Information about {name}', {name: row.name}), () => showInformation(content, api, signal, base, row.name)));
			if (canInstall && row.canRemove) {
				const remove = iconLink('delete', message('Remove {name}', {name: row.name}), installAddress('remove', row.name, row.repository));
				remove.dataset.danger = '';
				actions.append(remove);
			}
			return [name, row.repository || '-', statusBadge(row), versionCell(row), row.comment, actions];
		});
		results.replaceChildren(table([message('Package'), message('Source'), message('Status'), message('Version'), message('Description'), 'Actions'], shown,
			{sortable: [0, 1, 3], empty: state.rows.length ? message('No matching packages.') : message('There are no packages installed.'),
			emptyDetail: state.rows.length ? message('Change the search or the filters.') : undefined}));
		pages.replaceChildren(pager(page, last, target => { page = target; display(); }));
	}
	for (const control of [search, kind, status]) control.addEventListener(control === search ? 'input' : 'change', () => { page = 1; display(); });
	display();
}

export async function render(ctx) {
	const {target: content, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request('/api/v1' + base, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	if (!state.available) {
		content.append(emptyState(message('The package tools are not available'), message('This system cannot run pkg, so it cannot list installed packages.')));
		return;
	}
	const notice = runningNotice(state.job);
	if (notice) content.append(notice);
	const updates = state.rows.filter(row => row.canUpgrade).length;
	if (updates > 0) content.append(badge(message('{count} updates available', {count: updates}), 'warn'));
	listing(content, state, registry.operations, api, signal);
	content.append(
		hint(
		message(
		'System packages change only through System Update. Optional packages and packages from custom repositories can be updated, reinstalled and removed here.')));
}
