/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Small DOM builders shared by the shell and the page modules: element, shared-look table, definition list.
import {classes, tableFrame} from './diagnostic-filters.js';
import {banner, emptyState, tabs as tabStrip, tab as tabLink, popupMenu} from './ui.js';
import {elementText, locale, message} from './language.js';
import {icon, iconForTitle} from './icons.js';

export function node(tag, text, className = '') {
	const item = document.createElement(tag);
	if (text !== undefined) item.textContent = elementText(tag, text);
	if (className) classes(item, className);
	return item;
}

// A table in the shared frame. `headers` are column titles ('Actions' for a row-action column); `rows` are arrays of strings or nodes.
// options: sortable (true or the column numbers that sort on a header click), numeric (right-aligned column numbers),
// empty (text shown instead of the table when there are no rows), emptyDetail.
export function table(headers, rows, {sortable = false, numeric = [], empty, emptyDetail} = {}) {
	const wrapper = tableFrame();
	if (empty !== undefined && rows.length === 0) { wrapper.append(emptyState(empty, emptyDetail)); return wrapper; }
	const element = node('table');
	const heading = element.createTHead().insertRow();
	const canSort = index => sortable === true ? headers[index] !== '' : Array.isArray(sortable) && sortable.includes(index);
	headers.forEach((name, index) => {
		const cell = node('th', message(name));
		cell.scope = 'col';
		if (name === '' || name === 'Actions') cell.classList.add('fs-actions-col');
		if (numeric.includes(index)) cell.classList.add('num');
		if (canSort(index)) cell.setAttribute('aria-sort', 'none');
		heading.append(cell);
	});
	const body = element.createTBody();
	const lines = [];
	for (const values of rows) {
		const row = body.insertRow();
		values.forEach((value, index) => {
			const cell = row.insertCell();
			cell.append(value ?? message('Unknown'));
			if (numeric.includes(index)) cell.classList.add('num');
		});
		lines.push(row);
	}
	if (sortable) heading.addEventListener('click', event => {
		const cell = event.target.closest('th[aria-sort]');
		if (!cell) return;
		const index = [...heading.cells].indexOf(cell);
		const direction = cell.getAttribute('aria-sort') === 'ascending' ? 'descending' : 'ascending';
		for (const other of heading.cells) if (other.hasAttribute('aria-sort')) other.setAttribute('aria-sort', 'none');
		cell.setAttribute('aria-sort', direction);
		const text = row => row.cells[index].textContent.trim();
		const numbers = lines.every(row => text(row) !== '' && Number.isFinite(Number(text(row))));
		lines.sort((a, b) => (numbers ? Number(text(a)) - Number(text(b)) : text(a).localeCompare(text(b), locale(), {numeric: true})) * (direction === 'ascending' ? 1 : -1));
		body.append(...lines);
	});
	wrapper.append(element);
	return wrapper;
}

export function facts(values) {
	const list = node('dl', undefined, 'facts');
	for (const [label, value] of values) {
		const pair = node('div');
		const detail = node('dd', value);
		if (detail.textContent.length > 40) detail.dataset.long = '';
		pair.append(node('dt', message(label)), detail);
		list.append(pair);
	}
	return list;
}

// ---- Page tab strips ---------------------------------------------------------------------------------------------------
// The navigation payload (`navigation.tabs`, NavigationDefinition) is the one definition of every tab strip. The shell registers it at
// sign-in and draws the strip of a page once, from the page's tab group; page modules do not build strips of their own.
let tabGroups = {};

export function setTabGroups(groups) {
	tabGroups = groups && typeof groups === 'object' ? groups : {};
}

function parts(path) {
	const url = new URL(path, 'https://appliance.invalid');
	return {pathname: url.pathname, search: url.search};
}

// The tab that is current at `path` (pathname plus query): an exact match, else a tab without a query on the same page,
// else a tab that lists the page as related.
function currentIndex(items, path) {
	const here = parts(path);
	let exact = -1, plain = -1, related = -1;
	items.forEach((item, index) => {
		if (!item.ported || item.path === null) return;
		const target = parts(item.path);
		if (target.pathname === here.pathname && target.search === here.search && exact === -1) exact = index;
		else if (target.pathname === here.pathname && target.search === '' && plain === -1) plain = index;
		else if ((item.related ?? []).some(entry => entry === here.pathname || entry === here.pathname + here.search) && related === -1) related = index;
	});
	return exact !== -1 ? exact : plain !== -1 ? plain : related;
}

/** The feature name of a tab group ("NTP", "OpenVPN"). */
export function tabGroupLabel(id) {
	return tabGroups[id]?.label ?? null;
}

/** The id of the tab group that lists `path`: the most specific (second-level) group first, or null. */
export function tabGroupFor(path) {
	const here = parts(path);
	let found = null;
	for (const group of Object.values(tabGroups)) {
		if (currentIndex(group.items, here.pathname + here.search) === -1) continue;
		if (found === null || group.parent) found = group.id;
	}
	return found;
}

// Tabs that do not fit move, from the end, into a More menu (the shared popupMenu; the links keep their link role and get the menu
// item class while they are in it).
function fit(nav) {
	const more = nav.querySelector('[data-tabs-more]');
	const menu = more.querySelector('.menu');
	more.popup.hide();
	while (menu.firstElementChild) { menu.firstElementChild.classList.remove('menu-item'); more.before(menu.firstElementChild); }
	more.hidden = true;
	if (nav.scrollWidth <= nav.clientWidth) return;
	more.hidden = false;
	const links = [...nav.querySelectorAll(':scope > a')];
	while (nav.scrollWidth > nav.clientWidth && links.length > 1) { const link = links.pop(); link.classList.add('menu-item'); menu.prepend(link); }
	more.querySelector('button').toggleAttribute('data-current', menu.querySelector('[aria-current]') !== null);
}

function strip(group, active) {
	const items = group.items;
	const nav = tabStrip(message(group.label));
	const current = currentIndex(items, active);
	items.forEach((item, index) => {
		const link = tabLink(message(item.label), item.ported ? item.path : '#');
		// Every tab carries its concept icon (page-design rule): the registered one, else the one its label names.
		const glyph = typeof item.icon === 'string' && /^fa-[a-z0-9-]{1,40}$/.test(item.icon)
			? Object.assign(document.createElement('i'), {className: 'fa-solid ' + item.icon}) : icon(iconForTitle(item.label));
		glyph.setAttribute('aria-hidden', 'true');
		glyph.classList.add('fs-tab-icon');
		link.prepend(glyph);
		if (item.ported) link.dataset.page = '';
		else {
			link.removeAttribute('href');
			link.setAttribute('aria-disabled', 'true');
			link.title = message(item.hint ?? 'Not ported yet');
		}
		if (index === current) link.setAttribute('aria-current', 'page');
		nav.append(link);
	});
	return fitPageTabs(nav, group.id);
}

/** Keep an existing page tab strip to one row, preserving each link and its current state in the overflow menu. */
export function fitPageTabs(nav, groupId) {
	nav.dataset.pageTabs = groupId;
	const more = document.createElement('div');
	more.dataset.tabsMore = '';
	more.hidden = true;
	const toggle = document.createElement('button');
	toggle.type = 'button';
	toggle.className = 'tab';
	toggle.textContent = message('More');
	const menu = document.createElement('div');
	more.append(toggle, menu);
	more.popup = popupMenu(toggle, menu, {role: 'none', placement: 'bottom-end'});
	nav.append(more);
	if (typeof ResizeObserver === 'function') new ResizeObserver(() => fit(nav)).observe(nav);
	return nav;
}

/**
 * The tab strip of a group for the page at `activePath` (pathname plus query): a wrapper holding the group's strip, below the strip of
 * its parent group when it has one. Members the identity may not open are already removed; members not ported yet are greyed.
 * Returns null when the group is unknown or leaves fewer than two tabs.
 */
export function pageTabs(groupId, activePath) {
	const group = tabGroups[groupId];
	if (!group || group.items.length < 2) return null;
	const wrapper = node('div');
	wrapper.dataset.pageTabsHost = '';
	const parent = group.parent ? tabGroups[group.parent] : null;
	if (parent && parent.items.length >= 2) wrapper.append(strip(parent, activePath));
	wrapper.append(strip(group, activePath));
	return wrapper;
}

// ---- Missing programs ------------------------------------------------------------------------------------------------------
// One warning line per package the server reports as not installed (System\ProgramAvailability::missing): the setting is saved,
// but nothing runs it yet. Pages put the returned banners above the affected panel; an empty list returns nothing.
export function missingPrograms(notices) {
	return (Array.isArray(notices) ? notices : []).filter(item => item && typeof item.message === 'string').map(item => {
		const line = banner(message('Saved; needs a package that is not installed') + ' (' + item.package + '). ' + message(item.effect), undefined, 'warn');
		line.dataset.missingProgram = item.feature;
		return line;
	});
}
