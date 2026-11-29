/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// A searchable, paged list of saved records (page design "Lists"): search box kept in the URL, record count, the page's
// buttons, the table with icon row actions and the empty state.
import {message as t} from './language.js';
import {listToolbar} from './settings-form.js';
import {countLabel, el, emptyState, labeled, pager, rowActions, tableWrap} from './ui.js';

const PER_PAGE = 25;

/**
 * columns: [{title, cell(row) -> string|Node, num}]; text(row) is what the search looks in; actions(row) returns the row
 * action nodes (omit it for no Actions column). `noun`/`nouns` label the count, `search` the search box.
 */
export function recordList(content, {rows, columns, text, actions, buttons = [], search, noun, nouns, empty, emptyDetail, signal}) {
	const input = el('input');
	input.type = 'search';
	input.value = new URLSearchParams(location.search).get('q') ?? '';
	const filters = el('div');
	labeled(filters, search, input);
	const count = countLabel(noun, nouns);
	const bar = listToolbar(...buttons);
	bar.prepend(filters.firstElementChild, count);
	const results = el('div');
	content.append(bar, results);
	let page = 1;
	const display = () => {
		const term = input.value.trim().toLowerCase();
		const shown = rows.filter(row => !term || text(row).toLowerCase().includes(term));
		count.update(shown.length);
		if (!shown.length) {
			results.replaceChildren(emptyState(rows.length ? t('Nothing matches the search.') : empty, rows.length ? undefined : emptyDetail));
			return;
		}
		const last = Math.max(1, Math.ceil(shown.length / PER_PAGE));
		page = Math.min(page, last);
		const grid = el('table');
		const head = grid.createTHead().insertRow();
		for (const column of [...columns, ...(actions ? [{title: t('Actions'), actions: true}] : [])]) {
			const cell = el('th', column.title);
			cell.scope = 'col';
			if (column.actions) cell.className = 'fs-actions-col';
			head.append(cell);
		}
		const body = grid.createTBody();
		for (const row of shown.slice((page - 1) * PER_PAGE, page * PER_PAGE)) {
			const line = body.insertRow();
			if (row.disabled) line.dataset.disabled = '';
			for (const column of columns) line.insertCell().append(column.cell(row) ?? '');
			if (actions) line.insertCell().append(rowActions(...actions(row)));
		}
		results.replaceChildren(tableWrap(grid), pager(page, last, target => { page = target; display(); }));
	};
	input.addEventListener('input', () => {
		const query = new URLSearchParams(location.search);
		if (input.value) query.set('q', input.value);
		else query.delete('q');
		history.replaceState(history.state, '', location.pathname + (query.size ? '?' + query : ''));
		page = 1;
		display();
	}, {signal});
	display();
}
