/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Firewall > Aliases > All (1.2 firewall_aliases.php?tab=all): every alias in one searchable list with a type filter. Read only; the
// name opens the tab that edits the alias.
import {message as t} from '../shared/language.js';
import {el, countLabel, emptyState, labeled, searchField, tableWrap, toolbar, toolbarFill} from '../shared/ui.js';

const ELLIPSIS = '…';

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const data = await api.request('/api/v1/firewall/aliases/all', {signal});
	if (signal.aborted) return;
	if (!Array.isArray(data?.aliases)) throw new Error('Invalid alias list.');
	if (data.aliases.length === 0) {
		target.append(emptyState(t('No aliases yet.'), t('Create aliases on the IP, Ports and URLs tabs.')));
		return;
	}
	const search = searchField(t('Search aliases'), t('Search aliases'));
	const type = el('select');
	type.add(new Option(t('All types'), ''));
	for (const label of [...new Set(data.aliases.map(alias => alias.type))].sort()) type.add(new Option(t(label), label));
	const filters = el('div');
	filters.className = 'd-flex flex-wrap gap-5';
	labeled(filters, t('Type'), type);
	const count = countLabel('alias', 'aliases');
	const grid = el('table');
	const headings = grid.createTHead().insertRow();
	for (const title of ['Name', 'Type', 'Values', 'Description']) {
		const cell = el('th', t(title));
		cell.scope = 'col';
		headings.append(cell);
	}
	const body = grid.createTBody();
	const rows = data.aliases.map(alias => {
		const line = document.createElement('tr');
		const name = line.insertCell();
		const link = el('a', alias.name);
		link.href = alias.path;
		link.dataset.page = '';
		name.append(link);
		line.insertCell().textContent = t(alias.type);
		const values = line.insertCell();
		values.textContent = alias.values.join(', ') + (alias.count > alias.values.length ? ', ' + ELLIPSIS : '');
		values.title = t('{count} entries', {count: alias.count});
		line.insertCell().textContent = alias.descr;
		return {alias, line, text: (alias.name + ' ' + alias.type + ' ' + alias.values.join(' ') + ' ' + alias.descr).toLowerCase()};
	});
	const draw = () => {
		const needle = search.input.value.trim().toLowerCase();
		const shown = rows.filter(row => (type.value === '' || row.alias.type === type.value) && (needle === '' || row.text.includes(needle)));
		body.replaceChildren(...shown.map(row => row.line));
		count.update(shown.length);
	};
	search.input.addEventListener('input', draw, {signal});
	type.addEventListener('change', draw, {signal});
	target.append(toolbar(search.box, filters, toolbarFill(), count), tableWrap(grid));
	draw();
}
