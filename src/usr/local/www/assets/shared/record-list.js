/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// A searchable, paged list of saved records (page design "Lists"): search box kept in the URL, record count, the page's
// buttons, the table with icon row actions and the empty state.
import {message as t} from './language.js';
import {addButton, countLabel, el, emptyState, hint, pager, panel as formPanel, rememberPanel, rowActions, searchField,
	tableWrap, toolbar, toolbarFill} from './ui.js';

const PER_PAGE = 25;

/**
 * columns: [{title, cell(row) -> string|Node, num}]; text(row) is what the search looks in; actions(row) returns the row
 * action nodes (omit it for no Actions column). `noun`/`nouns` label the count, `search` the search box.
 * A column with `sort: true` sorts by its text from the heading.
 *
 * The list is one framed panel (the 2.0 look): with a `title` a collapsible panel (`panel: {key, icon, note, placeholder}` names its
 * memory key, icon and the one-line hint in its heading), else a plain frame. In it: Add (`create`), the search box and the
 * count in one toolbar, then the table, or an empty state with the icon and Add. `footnote` is a line under a list that has
 * records; `noMatch` replaces "Nothing matches the search.".
 */
export function recordList(content, {rows, columns, text, actions, buttons = [], create, title, headingIcon, search, noun, nouns, empty, emptyDetail,
	pageKey, searchKey = 'q', signal, panel = {}, footnote, noMatch}) {
	const framed = searchField(search, panel.placeholder ?? search);
	const input = framed.input;
	input.value = new URLSearchParams(location.search).get(searchKey) ?? '';
	input.maxLength = 64;
	const count = countLabel(noun, nouns);
	const results = el('div');
	const iconName = panel.icon ?? headingIcon;
	const list = title ? formPanel(title, true, {icon: iconName, note: panel.note}) : el('div');
	if (title) rememberPanel(list, panel.key ?? 'page:' + location.pathname, title);
	list.dataset.fsRecordPanel = '';
	const bar = toolbar();
	if (create) {
		const divider = el('span');
		divider.dataset.toolbarDivider = '';
		bar.append(addButton(create.label, create.open), divider);
	}
	bar.append(framed.box, toolbarFill(), count, ...buttons);
	list.append(bar, results);
	content.append(list);
	const footer = footnote ? hint(footnote) : null;
	let sorted = null;
	const initial = pageKey && new URLSearchParams(location.search).get(pageKey);
	let page = initial && /^[1-9][0-9]{0,5}$/.test(initial) ? Number(initial) : 1;
	function rememberPage(target) {
		page = target;
		if (!pageKey) return;
		const url = new URL(location.href);
		if (page === 1) url.searchParams.delete(pageKey);
		else url.searchParams.set(pageKey, String(page));
		history.replaceState(history.state, '', url.pathname + url.search + url.hash);
	}
	const display = () => {
		const term = input.value.trim().toLowerCase();
		const shown = rows.filter(row => !term || text(row).toLowerCase().includes(term));
		count.update(shown.length);
		if (sorted) {
			const value = row => { const cell = sorted.column.cell(row); return cell instanceof Node ? cell.textContent : String(cell ?? ''); };
			shown.sort((a, b) => value(a).localeCompare(value(b), undefined, {numeric: true}) * sorted.direction);
		}
		const last = Math.max(1, Math.ceil(shown.length / PER_PAGE));
		page = Math.min(page, last);
		const grid = el('table');
		const head = grid.createTHead().insertRow();
		for (const column of [...columns, ...(actions && rows.length ? [{title: t('Actions'), actions: true}] : [])]) {
			const cell = el('th', column.title);
			cell.scope = 'col';
			if (column.actions) cell.className = 'fs-actions-col';
			if (column.sort) {
				const state = sorted?.column === column ? sorted.direction : 0;
				cell.setAttribute('aria-sort', state > 0 ? 'ascending' : state < 0 ? 'descending' : 'none');
				cell.tabIndex = 0;
				const toggle = () => {
					sorted = {column, direction: state > 0 ? -1 : 1};
					display();
					results.querySelector('th[aria-sort]:not([aria-sort="none"])')?.focus();
				};
				cell.addEventListener('click', toggle);
				cell.addEventListener('keydown', event => {
					if (event.key !== 'Enter' && event.key !== ' ') return;
					event.preventDefault();
					toggle();
				});
			}
			head.append(cell);
		}
		const body = grid.createTBody();
		for (const row of shown.slice((page - 1) * PER_PAGE, page * PER_PAGE)) {
			const line = body.insertRow();
			if (row.disabled) line.dataset.disabled = '';
			for (const column of columns) line.insertCell().append(column.cell(row) ?? '');
			if (actions) line.insertCell().append(rowActions(...actions(row)));
		}
		// A panel shows no column headings over nothing.
		results.replaceChildren(...(!shown.length ? [] : [tableWrap(grid)]));
		if (shown.length) results.append(pager(page, last, target => { rememberPage(target); display(); }));
		else results.append(emptyState(rows.length ? noMatch ?? t('Nothing matches the search.') : empty, rows.length ? undefined : emptyDetail,
			!rows.length && create ? addButton(create.label, create.open) : null, !rows.length ? iconName : undefined));
		if (footer && rows.length) list.append(footer);
	};
	input.addEventListener('input', () => {
		const query = new URLSearchParams(location.search);
		if (pageKey) query.delete(pageKey);
		if (input.value) query.set(searchKey, input.value);
		else query.delete(searchKey);
		history.replaceState(history.state, '', location.pathname + (query.size ? '?' + query : ''));
		page = 1;
		display();
	}, {signal});
	display();
}
