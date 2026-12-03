/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {addButton, asIconButton, badge as pill, emptyState, style, button, el, errorOutput, modal, toSwitch} from '../shared/ui.js';
import {classes, tableFrame} from '../shared/diagnostic-filters.js';
import {RequestError, registerForm} from '../shared/commands.js';
import {missingPrograms} from '../shared/page-parts.js';
import {message} from '../shared/language.js';

const page = '/system/user-manager';
const base = '/api/v1' + page;
const PAGE_SIZE = 25;
const PRIVILEGE_PAGE = 10;
const ALL_GROUP = 'all';
const PASSWORD_HINT = 'Hints: at least 8 characters, at most 72 bytes, and not identical to the user name.';
let sequence = 0;

function node(tag, text, className = '') {
	const item = el(tag, text);
	if (className) classes(item, className);
	return item;
}

function badge(text, kind = 'info', title = '') {
	const item = pill(text, {up: 'pass', off: 'neutral', info: 'info', group: 'info', warn: 'warn'}[kind] ?? 'neutral');
	if (title) item.title = title;
	return item;
}

function whenStyled(signal) {
	if (document.querySelector('link[data-user-manager]')) return Promise.resolve();
	return new Promise(resolve => {
		const link = el('link');
		link.rel = 'stylesheet';
		link.href = '/assets/system/user-manager.css';
		link.dataset.userManager = '';
		link.addEventListener('load', resolve, {once: true});
		link.addEventListener('error', resolve, {once: true});
		signal.addEventListener('abort', resolve, {once: true});
		document.head.append(link);
	});
}

/** The list filters live in the URL fragment: it survives reloads and history without reaching the server. */
function readFilters() {
	const params = new URLSearchParams(location.hash.slice(1));
	const number = Number.parseInt(params.get('page') ?? '1', 10);
	return {search: params.get('q') ?? '', status: params.get('status') ?? '', page: Number.isSafeInteger(number) && number > 0 ? number - 1 : 0};
}

function keepFilters(state) {
	const params = new URLSearchParams();
	if (state.search) params.set('q', state.search);
	if (state.status) params.set('status', state.status);
	if (state.page > 0) params.set('page', String(state.page + 1));
	const hash = params.toString();
	history.replaceState(history.state, '', location.pathname + location.search + (hash ? '#' + hash : ''));
}

export async function userManagerPage(content, api, signal, permissions, view, announce) {
	const allowed = {users: permissions.userManager, groups: permissions.groupManager, password: permissions.ownPassword};
	if (!allowed[view]) throw new RequestError(403);
	const [, forms] = await Promise.all([whenStyled(signal), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const context = {content, api, signal, announce, ops: forms.operations ?? {}, permissions};
	if (view === 'groups') await groupsTab(context);
	else if (view === 'password') passwordTab(context);
	else await usersTab(context);
}

// ---- Shared pieces ---------------------------------------------------------------------------------------------

// The shared modal(): Esc closes, Tab stays inside, the focus returns to the opener. `dialog` is the modal control (close()).
function dialogShell(context, title, opener, wide = false) {
	const {content, signal} = context;
	const shell = modal({className: 'um-dialog' + (wide ? ' is-wide' : ''), host: content, opener, signal});
	const heading = el('h2', title);
	heading.id = 'um-dialog-title-' + (++sequence);
	shell.labelBy(heading);
	const inner = node('div', undefined, 'um-dialog-body');
	const loading = node('p', 'Loading…', 'quiet');
	loading.setAttribute('role', 'status');
	inner.append(loading);
	shell.dialog.append(heading, inner);
	shell.open();
	return {dialog: shell, inner};
}

function failure(inner, dialog, error) {
	const message = node('p', error?.message ?? 'The details could not be loaded.', 'error');
	message.setAttribute('role', 'alert');
	inner.replaceChildren(message, actionRow(button(message('Close'), () => dialog.close())));
}

function actionRow(...items) {
	const row = node('div', undefined, 'row-actions um-actions');
	row.append(...items);
	return row;
}

function field(parent, labelText, input, name, helps = []) {
	const label = el('label', labelText);
	label.htmlFor = input.id;
	const cell = el('div');
	cell.append(input);
	const described = [];
	helps.forEach((text, index) => {
		const help = node('p', text, 'quiet um-help');
		help.id = input.id + '-help' + index;
		described.push(help.id);
		cell.append(help);
	});
	const error = errorOutput(name);
	error.id = input.id + '-error';
	described.push(error.id);
	input.setAttribute('aria-describedby', described.join(' '));
	cell.append(error);
	parent.append(label, cell);
	return input;
}

function textInput(id, value, type = 'text') {
	const input = el('input');
	input.type = type;
	input.id = id;
	input.value = value ?? '';
	input.autocomplete = type === 'password' ? 'new-password' : 'off';
	return input;
}

// `pick`: one choice of a list stays a checkbox; the other options are switches.
function checkbox(id, labelText, checked, {pick = false} = {}) {
	const input = el('input');
	input.type = 'checkbox';
	input.id = id;
	input.checked = checked === true;
	const label = el('label');
	label.className = 'um-check';
	label.htmlFor = id;
	label.append(pick ? input : toSwitch(input), node('span', labelText));
	return {input, label};
}

function section(title) {
	const box = el('fieldset');
	box.className = 'um-section';
	box.append(node('legend', title));
	return box;
}

/** A named, searchable list of checkboxes: the accessible replacement for the move-between-lists control. */
function checkList(id, label, items, selected, {disabled = false, empty = '', locked = new Set()} = {}) {
	const group = el('div');
	group.className = 'um-checklist';
	group.setAttribute('role', 'group');
	group.setAttribute('aria-label', label);
	const search = textInput(id + '-search', '', 'search');
	search.placeholder = message('Search ') + label.toLowerCase() + '…';
	search.setAttribute('aria-label', message('Search ') + label.toLowerCase());
	search.hidden = items.length <= 8;
	const list = node('div', undefined, 'um-checklist-items');
	const boxes = new Map();
	for (const [index, item] of items.entries()) {
		const {input, label: wrapper} = checkbox(id + '-' + index, item + (locked.has(item) ? ' (remote group)' : ''), selected.has(item), {pick: true});
		input.value = item;
		input.disabled = disabled || locked.has(item);
		boxes.set(item, input);
		list.append(wrapper);
	}
	const none = node('p', items.length === 0 ? empty : 'Nothing matches the search.', 'quiet');
	none.hidden = items.length !== 0 ? true : empty === '';
	search.addEventListener('input', () => {
		const needle = search.value.trim().toLowerCase();
		let shown = 0;
		for (const [item, input] of boxes) {
			const match = needle === '' || item.toLowerCase().includes(needle);
			input.closest('[data-field]').hidden = !match;
			if (match) shown += 1;
		}
		none.hidden = shown !== 0;
	});
	group.append(search, list, none);
	return {group, values: () => [...boxes].filter(([item, input]) => input.checked && !locked.has(item)).map(([item]) => item), boxes};
}

function sourceBadge(source) {
	if (source === 'direct') return badge('Direct', 'info', 'Assigned to this account directly');
	const name = String(source).replace(/^group:/, '');
	return badge(message('Group: {name}', {name}), 'group', message('Inherited from the group {name}', {name}));
}

/** A bounded list: filter box, count and pages for a table the operator may have many rows in. */
function listControls(state, onChange, labelText, extra) {
	const toolbar = node('div', undefined, 'um-toolbar');
	const search = el('input');
	search.type = 'search';
	search.id = 'um-search-' + (++sequence);
	search.placeholder = labelText;
	search.value = state.search;
	const searchLabel = node('label', labelText, 'visually-hidden');
	searchLabel.htmlFor = search.id;
	toolbar.append(searchLabel, search);
	let status = null;
	if (extra?.status) {
		status = el('select');
		status.id = 'um-status-' + sequence;
		for (const [value, label] of extra.status) status.add(new Option(message(label), value));
		status.value = state.status;
		const statusLabel = node('label', 'Show accounts', 'visually-hidden');
		statusLabel.htmlFor = status.id;
		toolbar.append(statusLabel, status);
		status.addEventListener('change', () => { state.status = status.value; state.page = 0; onChange(); });
	}
	search.addEventListener('input', () => { state.search = search.value; state.page = 0; onChange(); });
	return {toolbar, search};
}

function pager(state, onChange, label) {
	const box = node('div', undefined, 'row-actions um-pager');
	box.setAttribute('role', 'group');
	box.setAttribute('aria-label', label);
	const previous = button(message('Previous'), () => { state.page -= 1; onChange(); });
	const next = button(message('Next'), () => { state.page += 1; onChange(); });
	const position = node('span', undefined, 'quiet');
	box.append(previous, position, next);
	return {box, update(pages) {
		box.hidden = pages <= 1;
		previous.disabled = state.page === 0;
		next.disabled = state.page >= pages - 1;
		position.textContent = message('Page ') + (state.page + 1) + ' of ' + pages;
	}};
}

function headerRow(table, names) {
	const head = table.createTHead().insertRow();
	for (const name of names) {
		const cell = el('th');
		cell.scope = 'col';
		if (name !== '') cell.append(name);
		head.append(cell);
	}
	return head;
}

function visuallyHidden(text) {
	return node('span', text, 'visually-hidden');
}

/** A yes/no dialog that is also the registered command form, so Enter, Space and Escape behave as in any dialog. */
function confirmCommand(context, {title, lead, items = [], descriptor, command, body, confirmLabel, opener, done}) {
	const {api, signal} = context;
	const {dialog, inner} = dialogShell(context, title, opener);
	const form = el('form');
	form.setAttribute('aria-label', title);
	form.append(node('p', lead));
	if (items.length) {
		const list = node('ul', undefined, 'um-confirm-list');
		for (const item of items) list.append(node('li', item));
		form.append(list);
	}
	const summary = errorOutput();
	const submit = el('button', confirmLabel);
	submit.type = 'submit';
	style(submit, 'button.danger');
	submit.disabled = true;
	const cancel = button(message('Cancel'), () => dialog.close());
	form.append(summary, actionRow(cancel, submit));
	inner.replaceChildren(form);
	if (!descriptor) {
		submit.remove();
		form.append(node('p', 'Your key can view but not change accounts.', 'quiet'));
	} else {
		registerForm(form, {descriptor, signal, computed: Object.fromEntries(Object.entries(body).map(([key, value]) => [key, () => value])),
			async execute(values) {
				const receipt = await api.request(descriptor.path, {method: descriptor.method, command, body: values, signal});
				if (!signal.aborted) { dialog.close(); await done(receipt); }
			}});
	}
	cancel.focus();
	return dialog;
}

// ---- Privileges: add and remove ---------------------------------------------------------------------------------

async function openPrivilegeAdder(context, {target, name, held, revision, opener, saved}) {
	const {api, signal, ops} = context;
	const descriptor = ops.addAccountPrivileges;
	const {dialog, inner} = dialogShell(context, 'Add privileges to ' + name, opener, true);
	let catalogue;
	try { catalogue = (await api.request(base + '/privileges', {signal})).privileges ?? []; }
	catch (error) { if (!signal.aborted) failure(inner, dialog, error); return; }
	if (signal.aborted) return;
	const form = el('form');
	form.setAttribute('aria-label', message('Add privileges'));
	form.append(node('p', 'Tick the privileges to add. Search matches names and descriptions.', 'quiet'));
	const toolbar = node('div', undefined, 'um-toolbar');
	const search = el('input');
	search.type = 'search';
	search.id = 'um-priv-search';
	search.placeholder = message('Search privileges…');
	const searchLabel = node('label', 'Search privileges', 'visually-hidden');
	searchLabel.htmlFor = search.id;
	const only = checkbox('um-priv-only', 'Selected only', false, {pick: true});
	toolbar.append(searchLabel, search, only.label);
	const count = node('p', undefined, 'quiet');
	count.setAttribute('role', 'status');
	const list = node('div', undefined, 'um-privilege-list');
	const empty = node('p', 'No privilege matches the search.', 'quiet');
	empty.hidden = true;
	const rows = new Map();
	for (const [index, item] of catalogue.entries()) {
		const already = held.has(item.id);
		const unavailable = already || item.held === false;
		const {input, label} = checkbox('um-priv-' + index, item.label || item.id, false, {pick: true});
		input.value = item.id;
		input.disabled = unavailable;
		label.className = 'um-check um-privilege';
		const text = node('span', undefined, 'um-privilege-text');
		text.append(node('strong', item.label || item.id));
		text.append(node('span', item.id, 'um-mono quiet'));
		if (item.description) text.append(node('span', item.description, 'quiet'));
		if (already) text.append(node('span', 'Already assigned.', 'quiet'));
		else if (item.held === false) text.append(node('span', 'You do not hold this privilege, so you cannot grant it.', 'quiet'));
		label.replaceChildren(input, text);
		if (item.warning) label.append(badge('Admin-level', 'warn', item.warning));
		rows.set(item.id, {input, label, text: [item.id, item.label, item.description].join(' ').toLowerCase(), item});
		list.append(label);
		input.addEventListener('change', filter);
	}
	function selected() { return [...rows.values()].filter(row => row.input.checked).map(row => row.item.id); }
	function filter() {
		const needle = search.value.trim().toLowerCase();
		let shown = 0;
		for (const row of rows.values()) {
			const match = (needle === '' || row.text.includes(needle)) && (!only.input.checked || row.input.checked);
			row.label.hidden = !match;
			if (match) shown += 1;
		}
		empty.hidden = shown !== 0;
		count.textContent = selected().length + ' selected';
	}
	search.addEventListener('input', filter);
	only.input.addEventListener('change', filter);
	const warning = node('p', 'Privileges marked Admin-level effectively give administrator access. Take care when granting them.', 'um-note');
	warning.setAttribute('role', 'note');
	warning.hidden = !catalogue.some(item => item.warning);
	const summary = errorOutput();
	const submit = addButton(message('Add privileges'));
	submit.type = 'submit';
	submit.disabled = true;
	const cancel = button(message('Cancel'), () => dialog.close());
	form.append(toolbar, count, list, empty, warning, errorOutput('privileges'), summary, actionRow(cancel, submit));
	inner.replaceChildren(form);
	filter();
	search.focus();
	if (!descriptor) {
		submit.remove();
		form.append(node('p', 'Your key can view but not change privileges.', 'quiet'));
		return;
	}
	registerForm(form, {descriptor, signal, computed: {revision: () => revision(), target: () => target, name: () => name, privileges: selected},
		async execute(body) {
			if (body.privileges.length === 0) throw new RequestError(422, {message: 'Choose at least one privilege.', fields: {privileges: 'Choose at least one privilege.'}});
			const receipt = await api.request(descriptor.path, {method: descriptor.method, command: 'addAccountPrivileges', body, signal});
			if (signal.aborted) return;
			dialog.close();
			await saved(receipt);
		}});
}

function privilegeTable(context, detail, {target, name, canEdit, revision, fetchDetail, announce, copied = false}) {
	const {ops, api, signal, permissions} = context;
	const box = node('div', undefined, 'um-privileges');
	const state = {search: '', page: 0};
	const rows = [...(detail.privileges ?? [])];
	const toolbar = node('div', undefined, 'um-toolbar');
	const search = el('input');
	search.type = 'search';
	search.id = 'um-eff-search-' + (++sequence);
	search.placeholder = message('Search effective privileges…');
	const searchLabel = node('label', 'Search effective privileges', 'visually-hidden');
	searchLabel.htmlFor = search.id;
	toolbar.append(searchLabel, search);
	const canAdd = canEdit && !copied && permissions.userPrivileges && ops.addAccountPrivileges;
	let add = null;
	if (canAdd) {
		add = addButton(message('Add privileges'), () => openPrivilegeAdder(context, {target, name, held: new Set(rows.filter(row => (row.source ?? 'direct') === 'direct').map(row => row.id)),
			revision: () => revision.value, opener: add, saved: async receipt => { announce(receipt.message); await reload(receipt); }}));
		add.dataset.action = 'add-privileges';
		toolbar.append(add);
	}
	const count = node('p', undefined, 'quiet');
	count.setAttribute('role', 'status');
	const wrap = tableFrame();
	const table = el('table');
	table.setAttribute('aria-label', message('Effective privileges'));
	headerRow(table, ['Privilege', target === 'group' ? 'Status' : 'Source', visuallyHidden('Actions')]);
	const body = table.createTBody();
	wrap.append(table);
	const nav = pager(state, render, 'Privilege pages');
	box.append(toolbar, count, wrap, nav.box);

	async function reload(receipt) {
		if (receipt?.revision) revision.value = receipt.revision;
		const fresh = await fetchDetail();
		if (signal.aborted) return;
		revision.value = fresh.revision ?? revision.value;
		rows.splice(0, rows.length, ...(fresh.privileges ?? []));
		render();
	}

	function render() {
		const needle = state.search.trim().toLowerCase();
		const shown = rows.filter(row => needle === '' || [row.id, row.label, row.source].join(' ').toLowerCase().includes(needle));
		const pages = Math.max(1, Math.ceil(shown.length / PRIVILEGE_PAGE));
		state.page = Math.min(Math.max(0, state.page), pages - 1);
		body.replaceChildren();
		for (const row of shown.slice(state.page * PRIVILEGE_PAGE, (state.page + 1) * PRIVILEGE_PAGE)) body.append(privilegeRow(row));
		count.textContent = rows.length === 0 ? 'No privileges.' : shown.length === rows.length ? rows.length + (rows.length === 1 ? ' privilege' : ' privileges')
			: shown.length + ' of ' + rows.length + ' privileges';
		wrap.hidden = shown.length === 0;
		nav.update(pages);
	}

	function privilegeRow(row) {
		const tr = el('tr');
		tr.dataset.privilege = row.id;
		const name_ = tr.insertCell();
		name_.append(node('strong', row.label || row.id), node('div', row.id, 'um-mono quiet'));
		if (row.warning) name_.append(' ', badge('Admin-level', 'warn', row.warning));
		if (row.known === false) name_.append(' ', badge('Unknown', 'warn', 'This privilege is not offered by this system'));
		tr.insertCell().append(target === 'group' ? badge('Assigned', 'info', 'Assigned to this group') : sourceBadge(row.source ?? 'direct'));
		const action = tr.insertCell();
		if (canEdit && !copied && (row.source ?? 'direct') === 'direct' && ops.removeAccountPrivilege) {
			const remove = button(message('Remove'), () => confirmCommand(context, {title: 'Remove privilege', lead: 'Remove this privilege from ' + name + '?',
				items: [row.label || row.id], descriptor: ops.removeAccountPrivilege, command: 'removeAccountPrivilege',
				body: {revision: revision.value, target, name, privilege: row.id}, confirmLabel: 'Remove', opener: remove,
				done: async receipt => { announce(receipt.message); await reload(receipt); }}));
			remove.setAttribute('aria-label', message('Remove privilege ') + (row.label || row.id));
			remove.dataset.action = 'remove-privilege';
			asIconButton(remove, 'delete', 'danger');
			action.append(remove);
		}
		return tr;
	}

	search.addEventListener('input', () => { state.search = search.value; state.page = 0; render(); });
	render();
	return box;
}

// ---- Users ------------------------------------------------------------------------------------------------------

async function usersTab(context) {
	const {content, api, signal, ops, announce, permissions} = context;
	const state = {...readFilters(), data: await api.request(base + '/users', {signal}), selected: new Set()};
	if (signal.aborted) return;
	const sectionNode = el('section');
	const heading = node('div', undefined, 'section-title');
	heading.append(el('h2', message('Users')));
	const add = kind => addButton(message('Add user'), event => openUserEditor(context, null, event.currentTarget, refresh, () => state.data.revision), kind);
	const launch = ops.saveAccountUser ? add() : null;
	if (launch) {
		launch.dataset.action = 'add-user';
		heading.append(launch);
	}
	// The copy-files and tunnel-only shells come from packages; say when one is missing (System\ProgramAvailability).
	const missing = missingPrograms(state.data.missingPrograms);
	const controls = listControls(state, change, 'Search users…', {status: [['', 'All users'], ['enabled', 'Enabled'], ['disabled', 'Disabled']]});
	const bulk = el('button', message('Delete selected'));
	bulk.type = 'button';
	style(bulk, 'button.danger');
	bulk.dataset.action = 'bulk-delete';
	bulk.hidden = !ops.deleteAccountUsers;
	bulk.addEventListener('click', () => confirmDelete([...state.selected], bulk));
	controls.toolbar.append(bulk);
	const count = node('p', undefined, 'quiet');
	count.setAttribute('role', 'status');
	const wrap = tableFrame();
	const table = el('table');
	table.setAttribute('aria-label', message('Users'));
	const headRow = headerRow(table, ['', 'Username', 'Full name', 'Status', 'Groups', message('Two-factor'), visuallyHidden('Actions')]);
	const selectAll = el('input');
	selectAll.type = 'checkbox';
	selectAll.setAttribute('aria-label', message('Select all users on this page'));
	selectAll.hidden = !ops.deleteAccountUsers;
	headRow.cells[0].append(selectAll);
	const body = table.createTBody();
	wrap.append(table);
	const empty = el('div');
	const nav = pager(state, change, 'User pages');
	const info = node('div', undefined, 'um-callout');
	info.append(
		node(
		'p',
		'Additional users can be added here. User permissions for accessing the web interface can be assigned directly or inherited from group memberships. Some system object properties can be modified but they cannot be deleted.'),
		node('p', 'Accounts added here are also used for other parts of the system such as OpenVPN, IPsec and Captive Portal.'));
	sectionNode.append(heading, ...missing, controls.toolbar, count, wrap, empty, nav.box, info);
	content.append(sectionNode);

	function matches(user) {
		if (state.status === 'enabled' && user.disabled) return false;
		if (state.status === 'disabled' && !user.disabled) return false;
		const needle = state.search.trim().toLowerCase();
		return needle === '' || [user.name, user.fullName, ...(user.groups ?? [])].join(' ').toLowerCase().includes(needle);
	}

	function change() { render(); keepFilters(state); }

	function render() {
		const all = state.data.users ?? [];
		const users = all.filter(matches);
		const pages = Math.max(1, Math.ceil(users.length / PAGE_SIZE));
		state.page = Math.min(Math.max(0, state.page), pages - 1);
		const visible = users.slice(state.page * PAGE_SIZE, (state.page + 1) * PAGE_SIZE);
		body.replaceChildren();
		for (const user of visible) body.append(userRow(user));
		count.textContent = users.length === all.length ? all.length + (all.length === 1 ? ' user' : ' users') : users.length + ' of ' + all.length + ' users';
		wrap.hidden = users.length === 0;
		empty.hidden = users.length !== 0;
		empty.replaceChildren(all.length === 0 ? emptyState(message('No users.'), undefined, ops.saveAccountUser ? add('secondary') : undefined)
			: emptyState(message('No matching users.')));
		nav.update(pages);
		const deletable = visible.filter(user => user.canDelete);
		selectAll.disabled = deletable.length === 0;
		selectAll.checked = deletable.length > 0 && deletable.every(user => state.selected.has(user.name));
		updateBulk();
	}

	function updateBulk() {
		const names = new Set((state.data.users ?? []).filter(user => user.canDelete).map(user => user.name));
		for (const name of state.selected) if (!names.has(name)) state.selected.delete(name);
		bulk.disabled = state.selected.size === 0;
		bulk.textContent = state.selected.size === 0 ? 'Delete selected' : 'Delete selected (' + state.selected.size + ')';
	}

	function userRow(user) {
		const tr = el('tr');
		tr.dataset.user = user.name;
		if (user.disabled) tr.className = 'um-row-disabled';
		const pick = tr.insertCell();
		if (ops.deleteAccountUsers) {
			const box = el('input');
			box.type = 'checkbox';
			box.checked = state.selected.has(user.name);
			box.disabled = !user.canDelete;
			box.setAttribute('aria-label', message('Select ') + user.name);
			box.addEventListener('change', () => {
				if (box.checked) state.selected.add(user.name); else state.selected.delete(user.name);
				updateBulk();
				const deletable = (state.data.users ?? []).filter(matches).slice(state.page * PAGE_SIZE, (state.page + 1) * PAGE_SIZE).filter(item => item.canDelete);
				selectAll.checked = deletable.length > 0 && deletable.every(item => state.selected.has(item.name));
			});
			pick.append(box);
		}
		const name = tr.insertCell();
		name.append(node('strong', user.name));
		if (user.scope && user.scope !== 'user') name.append(' ', badge('System', 'info', 'Scope: ' + user.scope));
		tr.insertCell().append(user.fullName ?? '');
		const status = tr.insertCell();
		status.append(user.disabled ? badge('Disabled', 'off') : badge('Enabled', 'up'));
		if (user.expired) status.append(' ', badge('Expired', 'warn', 'The account expired on ' + user.expires));
		if (user.expires) status.append(node('div', (user.expired ? 'Expired ' : 'Expires ') + user.expires, 'quiet'));
		tr.insertCell().append((user.groups ?? []).join(', '));
		tr.insertCell().append(factorBadge(user.twoFactor));
		const actions = tr.insertCell();
		const box = node('div', undefined, 'fs-actions');
		const edit = button(user.canEdit && ops.saveAccountUser ? 'Edit' : 'View',
			() => openUserEditor(context, user.name, edit, refresh, () => state.data.revision, user.canEdit && !!ops.saveAccountUser));
		edit.setAttribute('aria-label', (user.canEdit && ops.saveAccountUser ? 'Edit ' : 'View ') + user.name);
		edit.dataset.action = 'edit';
		const remove = button(message('Delete'), () => confirmDelete([user.name], remove));
		remove.setAttribute('aria-label', message('Delete ') + user.name);
		remove.dataset.action = 'delete';
		style(remove, 'button.danger');
		remove.disabled = !user.canDelete || !ops.deleteAccountUsers;
		if (remove.disabled) remove.title = message('System accounts, your own account and protected accounts cannot be deleted.');
		asIconButton(edit, user.canEdit && ops.saveAccountUser ? 'edit' : 'info');
		asIconButton(remove, 'delete', 'danger');
		box.append(edit);
		if (user.twoFactor?.enrolled && user.canEdit && ops.resetUserTwoFactor) {
			const reset = button(message('Reset two-factor'), () => confirmReset(context, user.name, reset,
				async receipt => { announce(receipt.message); await refresh({name: user.name, action: 'edit'}); }));
			reset.setAttribute('aria-label', message('Reset two-factor for {name}', {name: user.name}));
			reset.dataset.action = 'reset-two-factor';
			asIconButton(reset, 'login-protection');
			box.append(reset);
		}
		if (ops.deleteAccountUsers) box.append(remove);
		actions.append(box);
		return tr;
	}

	function confirmDelete(names, opener) {
		if (names.length === 0) return;
		confirmCommand(context, {title: names.length === 1 ? 'Delete user' : 'Delete users',
			lead: names.length === 1 ? 'Delete this user?' : 'Delete the selected users?', items: names, descriptor: ops.deleteAccountUsers, command: 'deleteAccountUsers',
			body: {revision: state.data.revision, names}, confirmLabel: 'Delete', opener,
			done: async receipt => { announce(receipt.message); for (const name of names) state.selected.delete(name); await refresh(); }});
	}

	async function refresh(focus) {
		state.data = await api.request(base + '/users', {signal});
		if (signal.aborted) return;
		render();
		if (focus) body.querySelector('tr[data-user="' + CSS.escape(focus.name) + '"] [data-action="' + focus.action + '"]')?.focus();
		else (launch ?? controls.search).focus();
	}

	selectAll.addEventListener('change', () => {
		const visible = (state.data.users ?? []).filter(matches).slice(state.page * PAGE_SIZE, (state.page + 1) * PAGE_SIZE).filter(user => user.canDelete);
		for (const user of visible) { if (selectAll.checked) state.selected.add(user.name); else state.selected.delete(user.name); }
		render();
	});
	render();
}

// ---- Two-factor authentication ------------------------------------------------------------------------------------

function factorBadge(factor) {
	if (factor?.enrolled) return badge(message('On'), 'up', message('Two-factor authentication is set up'));
	if (factor?.required) return badge(message('Not set up'), 'warn', message('Required: the user sets it up at the next sign-in'));
	return badge(message('Off'), 'off');
}

function confirmReset(context, name, opener, done) {
	confirmCommand(context, {title: message('Reset two-factor authentication'),
		lead: message('The authenticator app and the recovery codes of this user stop working. A required user sets it up again at the next sign-in.'),
		items: [name], descriptor: context.ops.resetUserTwoFactor, command: 'resetUserTwoFactor', body: {name}, confirmLabel: message('Reset'), opener, done});
}

/** The user editor's own panel: the state, and require or reset, each confirmed in a dialog. */
function factorSection(context, detail, {editable, reload}) {
	const factor = detail.twoFactor;
	const box = section(message('Two-factor authentication'));
	box.dataset.twoFactorUser = '';
	const line = node('p');
	line.append(factorBadge(factor), ' ', factor.enrolled ? message('Unused recovery codes: {n}', {n: factor.recoveryRemaining})
		: message('The user sets it up under Account > Security.'));
	box.append(line);
	const groups = factor.requiredBy ?? [];
	box.append(node('p', factor.marked ? message('Required for this user.') : groups.length
		? message('Required by the group {names}.', {names: groups.join(', ')}) : message('Not required.'), 'quiet'));
	if (!editable) return box;
	const actions = node('div', undefined, 'um-factor-actions');
	const done = async receipt => { context.announce(receipt.message); await reload(); };
	if (context.ops.requireUserTwoFactor) {
		const toggle = button(message(factor.marked ? 'Stop requiring' : 'Require two-factor'), () => confirmCommand(context, {
			title: message(factor.marked ? 'Stop requiring two-factor authentication' : 'Require two-factor authentication'),
			lead: message(factor.marked ? 'This user may turn it off again, unless a group requires it.'
				: 'A user without it is signed out and sets it up at the next sign-in. SSH password sign-in waits until then.'),
			items: [detail.name], descriptor: context.ops.requireUserTwoFactor, command: 'requireUserTwoFactor',
			body: {name: detail.name, required: !factor.marked}, confirmLabel: message(factor.marked ? 'Stop requiring' : 'Require'), opener: toggle, done}));
		toggle.dataset.action = 'require-two-factor';
		actions.append(toggle);
	}
	if (factor.enrolled && context.ops.resetUserTwoFactor) {
		const reset = button(message('Reset two-factor'), () => confirmReset(context, detail.name, reset, done), 'danger');
		reset.dataset.action = 'reset-two-factor';
		actions.append(reset);
	}
	box.append(actions);
	return box;
}

async function groupNames(context, detail) {
	if (Array.isArray(detail?.availableGroups)) return detail.availableGroups.map(name => ({name, scope: 'local'}));
	if (!context.permissions.groupManager) return [];
	const groups = await context.api.request(base + '/groups', {signal: context.signal});
	return groups.groups.map(group => ({name: group.name, scope: group.scope}));
}

function selectInput(id, choices, value) {
	const select = el('select');
	select.id = id;
	for (const choice of choices) {
		const option = el('option', choice.label ?? choice.value);
		option.value = choice.value;
		option.selected = choice.value === value;
		select.append(option);
	}
	return select;
}

/**
 * The pinned "Create Certificate for User" fields: authority, key type, key length or curve, digest, lifetime. Key length and
 * curve show for their key type only. Without an authority that can sign it explains what is missing instead.
 */
function certificateFields(prefix, descriptor, authorities, defaults = {}) {
	const grid = node('div', undefined, 'um-form');
	const choices = name => (descriptor?.fields?.[name]?.choices ?? []).map(value => ({value: String(value)}));
	if (authorities.length === 0) {
		grid.append(
			el('span'),
			node(
			'p',
			'No private CAs found. A private CA is required to create a new user certificate. Create one in System > Certificates > Authorities first.',
			'quiet'));
		return {grid, ready: false, values: () => ({})};
	}
	const name = field(grid, '*Descriptive name', textInput(prefix + 'cert-name', defaults.name ?? ''), 'certName');
	name.dataset.computed = 'certName';
	name.maxLength = 128;
	const authority = field(grid, '*Certificate authority', selectInput(
		prefix + 'cert-ca', authorities.map(item => ({value: item.refid, label: item.descr})), authorities[0].refid), 'certCaref');
	authority.dataset.computed = 'certCaref';
	const type = field(grid, 'Key type', selectInput(prefix + 'cert-type', choices('certKeytype'), 'RSA'), 'certKeytype');
	type.dataset.computed = 'certKeytype';
	const rows = {};
	const track = key => { rows[key] = [grid.children[grid.children.length - 2], grid.children[grid.children.length - 1]]; };
	const length = field(grid, 'Key length', selectInput(prefix + 'cert-length', choices('certKeylen'), '2048'), 'certKeylen');
	length.dataset.computed = 'certKeylen';
	track('length');
	const curve = field(grid, 'Elliptic Curve Name', selectInput(prefix + 'cert-curve', choices('certEcname'), 'prime256v1'), 'certEcname');
	curve.dataset.computed = 'certEcname';
	track('curve');
	const digest = field(grid, 'Digest Algorithm', selectInput(prefix + 'cert-digest', choices('certDigest'), 'sha256'), 'certDigest',
		['The digest method used when the certificate is signed. The best practice is to use SHA256 or higher.']);
	digest.dataset.computed = 'certDigest';
	const lifetime = field(grid, 'Lifetime', textInput(prefix + 'cert-days', '3650'), 'certLifetime', ['Days until the certificate expires.']);
	lifetime.dataset.computed = 'certLifetime';
	lifetime.inputMode = 'numeric';
	const toggle = () => {
		for (const [key, show] of [['length', type.value === 'RSA'], ['curve', type.value === 'ECDSA']]) {
			for (const item of rows[key]) item.hidden = !show;
		}
	};
	type.addEventListener('change', toggle);
	toggle();
	return {grid, ready: true, values: () => ({certName: name.value.trim(), certCaref: authority.value, certKeytype: type.value,
		certKeylen: length.value, certEcname: curve.value, certDigest: digest.value,
		certLifetime: /^[0-9]+$/.test(lifetime.value.trim()) ? Number(lifetime.value.trim()) : lifetime.value.trim()})};
}

function userCertificateTable(context, detail, {revision, editable, opener, reload}) {
	const {ops, api, signal} = context;
	const box = node('div', undefined, 'um-certificates');
	const certificates = detail.certificates ?? [];
	if (certificates.length === 0) box.append(node('p', 'This user has no certificates.', 'quiet'));
	else {
		const wrap = tableFrame();
		const table = el('table');
		table.setAttribute('aria-label', message('User certificates'));
		headerRow(table, ['Name', 'CA', visuallyHidden('Actions')]);
		const body = table.createTBody();
		for (const certificate of certificates) {
			const tr = el('tr');
			tr.dataset.certificate = certificate.refid;
			const label = tr.insertCell();
			label.append(certificate.descr);
			if (certificate.revoked) label.append(' ', badge('Revoked', 'warn'));
			else if (certificate.expired) label.append(' ', badge('Expired', 'warn'));
			tr.insertCell().append(certificate.ca ?? '');
			const actions = tr.insertCell();
			if (editable && ops.removeAccountUserCertificate) {
				const remove = button(message('Remove'), () => confirmCommand(context, {
					title: 'Remove certificate association', lead: 'Remove this certificate from the user? The certificate itself is not deleted.',
					items: [certificate.descr], descriptor: ops.removeAccountUserCertificate, command: 'removeAccountUserCertificate',
					body: {revision: revision.value, user: detail.name, refid: certificate.refid}, confirmLabel: 'Remove', opener: remove,
					done: async receipt => { context.announce(receipt.message); await reload(); }}));
				remove.setAttribute('aria-label', message('Remove certificate ') + certificate.descr);
				remove.dataset.action = 'remove-certificate';
				asIconButton(remove, 'delete', 'danger');
				actions.append(remove);
			}
			body.append(tr);
		}
		wrap.append(table);
		box.append(wrap);
	}
	if (editable && ops.addAccountUserCertificate) {
		const add = addButton(message('Add certificate'), () => openCertificateAdder(
			context, detail, {revision, opener: add, saved: async receipt => { context.announce(receipt.message); await reload(); }}));
		add.dataset.action = 'add-certificate';
		box.append(add);
	}
	return box;
}

async function openCertificateAdder(context, detail, {revision, opener, saved}) {
	const {api, signal, ops} = context;
	const descriptor = ops.addAccountUserCertificate;
	const {dialog, inner} = dialogShell(context, 'Create certificate for ' + detail.name, opener, true);
	const form = el('form');
	form.setAttribute('aria-label', message('Create certificate for user'));
	const block = certificateFields('um-add-', descriptor, detail.certificateAuthorities ?? []);
	const summary = errorOutput();
	const submit = addButton(message('Create certificate'));
	submit.type = 'submit';
	submit.disabled = true;
	submit.hidden = !block.ready;
	form.append(block.grid, summary, actionRow(button(message('Cancel'), () => dialog.close()), submit));
	inner.replaceChildren(form);
	if (!block.ready) return;
	form.querySelector('input')?.focus();
	registerForm(form, {descriptor, signal, computed: {revision: () => revision.value, user: () => detail.name, ...Object.fromEntries(
		['certName', 'certCaref', 'certKeytype', 'certKeylen', 'certEcname', 'certDigest', 'certLifetime'].map(key => [key, () => block.values()[key]]))},
		async execute(body) {
			if (body.certName === '') throw new RequestError(422, {message: 'Enter a descriptive name.', fields: {certName: 'Enter a descriptive name.'}});
			const receipt = await api.request(descriptor.path, {method: descriptor.method, command: 'addAccountUserCertificate', body, signal});
			if (signal.aborted) return;
			dialog.close();
			await saved(receipt);
		}});
}

async function openUserEditor(context, name, opener, refresh, listRevision, editable = true) {
	const {api, signal, ops, announce} = context;
	const creating = name === null;
	const {dialog, inner} = dialogShell(context, creating ? 'Add user' : (editable ? 'Edit user ' : 'User ') + name, opener, true);
	const load = async () => {
		let detail;
		let groups;
		try {
			detail = creating ? {name: '', fullName: '', scope: 'user', disabled: false, expires: '', groups: [], privileges: [], authorizedKeys: '', canEdit: true}
				: await api.request(base + '/users/detail', {signal, query: new URLSearchParams({name: name})});
			groups = (await groupNames(context, detail)).filter(group => group.name !== ALL_GROUP);
		} catch (error) { if (!signal.aborted) failure(inner, dialog, error); return; }
		if (signal.aborted) return;
		const revision = {value: detail.revision ?? listRevision()};
		if (creating) {
			try {
				const list = await api.request(base + '/users', {signal});
				revision.value = list.revision;
				detail.certificateAuthorities = list.certificateAuthorities ?? [];
			}
			catch (error) { if (!signal.aborted) failure(inner, dialog, error); return; }
		}
		inner.replaceChildren(userForm(context, detail, groups, {creating, editable: editable && detail.canEdit !== false && !!ops.saveAccountUser,
			revision, close: () => dialog.close(), reload: load, dialog, opener,
			fetchDetail: () => api.request(base + '/users/detail', {signal, query: new URLSearchParams({name: detail.name})}),
			saved: async receipt => { announce(receipt.message); dialog.close(); await refresh(creating ? undefined : {name: receipt.name ?? name, action: 'edit'}); }}));
		inner.querySelector('input:not([disabled]), textarea:not([disabled])')?.focus();
	};
	await load();
}

function userForm(context, detail, groups, hooks) {
	const {ops, api, signal} = context;
	const {creating, editable, revision} = hooks;
	const descriptor = ops.saveAccountUser;
	const form = el('form');
	form.setAttribute('aria-label', message('User properties'));
	const system = detail.scope === 'system';
	const prefix = 'um-user-';

	const props = section('User Properties');
	const grid = node('div', undefined, 'um-form');
	grid.append(el('span'), node('p', 'Defined by ' + (system ? 'SYSTEM' : 'USER'), 'quiet'));
	const disabled = checkbox(prefix + 'disabled', 'This user cannot login', detail.disabled);
	disabled.input.dataset.computed = 'disabled';
	const disabledCell = el('div');
	disabledCell.append(disabled.label, errorOutput('disabled'));
	grid.append(el('span', message('Disabled')), disabledCell);
	const username = field(grid, creating ? '*Username' : 'Username', textInput(prefix + 'name', detail.name), 'name');
	username.dataset.computed = 'name';
	username.readOnly = system;
	username.maxLength = 32;
	const password = field(grid, creating ? '*Password' : 'Password', textInput(prefix + 'password', '', 'password'), 'password',
		['Enter a new password.' + (creating ? '' : ' Leave empty to keep the current password.'), PASSWORD_HINT]);
	password.dataset.computed = 'password';
	const confirm = field(grid, creating ? '*Confirm Password' : 'Confirm Password', textInput(prefix + 'confirm', '', 'password'), 'passwordConfirm',
		['Type the new password again for confirmation.']);
	confirm.dataset.computed = 'passwordConfirm';
	const fullName = field(grid, 'Full name', textInput(prefix + 'fullname', detail.fullName), 'fullName', ['User\'s full name, for administrative information only']);
	fullName.dataset.computed = 'fullName';
	const expires = field(grid, 'Expiration date', textInput(prefix + 'expires', detail.expires), 'expires',
		['Leave blank if the account shouldn\'t expire, otherwise enter the expiration date as MM/DD/YYYY']);
	expires.dataset.computed = 'expires';
	expires.placeholder = 'MM/DD/YYYY';
	props.append(grid);
	form.append(props);

	let newCertificate = null;
	let createCertificate = null;
	if (creating && descriptor?.fields?.createCert) {
		const certSection = section('Certificate');
		createCertificate = checkbox(prefix + 'createcert', 'Create a user certificate', false);
		createCertificate.input.dataset.computed = 'createCert';
		newCertificate = certificateFields(prefix, descriptor, detail.certificateAuthorities ?? context.certificateAuthorities ?? [], {name: ''});
		newCertificate.grid.hidden = true;
		createCertificate.input.addEventListener('change', () => { newCertificate.grid.hidden = !createCertificate.input.checked; });
		certSection.append(createCertificate.label, errorOutput('createCert'), newCertificate.grid);
		form.append(certSection);
	}

	const membership = section('Group membership');
	const selectedGroups = new Set(detail.groups ?? []);
	// A group the user is in but the operator cannot list stays a member rather than being dropped silently.
	// Membership of a remote group comes from the authentication server: it is shown but never sent.
	const locked = new Set(groups.filter(group => group.scope === 'remote').map(group => group.name));
	const available = [...new Set([...groups.map(group => group.name), ...selectedGroups].filter(group => group !== ALL_GROUP))];
	const list = checkList(prefix + 'groups', 'Groups', available, selectedGroups, {empty: 'No groups are defined.', locked});
	list.group.dataset.computed = 'groups';
	membership.append(node('p', 'Every user also belongs to the all group. Choose the additional groups.', 'quiet'), list.group, errorOutput('groups'));
	form.append(membership);

	if (!creating && detail.twoFactor) form.append(factorSection(context, detail, {editable, reload: hooks.reload}));

	let privileges = null;
	if (!creating) {
		const effective = section('Effective Privileges');
		privileges = node('div', undefined, 'um-privileges-holder');
		privileges.append(privilegeTable(context, detail, {target: 'user', name: detail.name, canEdit: editable, revision, opener: hooks.opener,
			fetchDetail: hooks.fetchDetail, announce: message => context.announce(message)}));
		effective.append(privileges);
		const rest = node('p', undefined, 'um-api');
		const keys = Number(detail.apiKeys ?? 0);
		const access = detail.restApi === false ? 'Not allowed (add the "System: REST API access" privilege) · ' : detail.restApi === true ? 'Allowed · ' : '';
		rest.append(node('strong', 'REST API: '), access + keys + (keys === 1 ? ' API key' : ' API keys'));
		effective.append(rest);
		form.append(effective);
	}

	if (!creating) {
		const owned = section('User Certificates');
		owned.append(userCertificateTable(context, detail, {revision, editable, opener: hooks.opener, reload: async () => { await hooks.reload(); }}));
		form.append(owned);
	}

	const keysSection = section('Keys');
	const keysGrid = node('div', undefined, 'um-form');
	const keys = el('textarea');
	keys.id = prefix + 'keys';
	keys.rows = 5;
	keys.spellcheck = false;
	keys.className = 'um-mono';
	keys.value = detail.authorizedKeysText ?? (typeof detail.authorizedKeys === 'string' ? detail.authorizedKeys : '');
	keys.dataset.computed = 'authorizedKeys';
	field(keysGrid, 'Authorized SSH Keys', keys, 'authorizedKeys', ['Enter authorized SSH keys for this user, one public key per line.']);
	const ipsec = field(keysGrid, 'IPsec Pre-Shared Key', textInput(prefix + 'ipsecpsk', '', 'password'), 'ipsecpsk',
		[
			detail.ipsecPskSet ? 'A key is set. Leave empty to keep it, or type a new one to replace it. ASCII characters only.' : 'Used for IPsec mobile clients with the user name as identifier. ASCII characters only.']);
	ipsec.dataset.computed = 'ipsecpsk';
	ipsec.maxLength = 256;
	let clearIpsec = null;
	if (detail.ipsecPskSet) {
		clearIpsec = checkbox(prefix + 'clearipsec', 'Remove the pre-shared key', false);
		clearIpsec.input.dataset.computed = 'clearIpsecPsk';
		const cell = el('div');
		cell.append(clearIpsec.label);
		keysGrid.append(el('span'), cell);
	}
	keysSection.append(keysGrid);
	form.append(keysSection);

	const shell = section('Shell Behavior');
	const history = checkbox(prefix + 'keephistory', 'Keep shell command history between login sessions', detail.keepHistory);
	history.input.dataset.computed = 'keephistory';
	shell.append(
		history.label,
		node(
		'p',
		'If this is checked, the history of commands typed in the shell (tcsh) is saved when the user logs out and restored at the next login. Only users with shell access have a shell.',
		'quiet'));
	form.append(shell);

	const summary = errorOutput();
	const reload = button(message('Reload'), () => hooks.reload());
	reload.hidden = true;
	const submit = creating ? addButton(message('Add user')) : el('button', message('Save'));
	submit.type = 'submit';
	submit.disabled = true;
	const cancel = button(editable ? 'Cancel' : 'Close', hooks.close);
	form.append(summary, actionRow(reload, cancel, submit));
	if (!editable || !descriptor) {
		for (const control of form.querySelectorAll('input, textarea')) if (control.closest('.um-privileges') === null) control.disabled = true;
		submit.remove();
		if (!descriptor) form.append(node('p', 'Your key can view but not change accounts.', 'quiet'));
		return form;
	}
	registerForm(form, {descriptor, signal, computed: {
		revision: () => revision.value, existing: () => creating ? '' : detail.name, name: () => username.value.trim(),
		fullName: () => fullName.value.trim(), password: () => password.value, passwordConfirm: () => confirm.value,
		expires: () => expires.value.trim(), disabled: () => disabled.input.checked, groups: () => list.values(), authorizedKeys: () => keys.value,
		ipsecpsk: () => ipsec.value, clearIpsecPsk: () => clearIpsec?.input.checked === true, keephistory: () => history.input.checked,
		createCert: () => createCertificate?.input.checked === true,
		...Object.fromEntries(['certName', 'certCaref', 'certKeytype', 'certKeylen', 'certEcname', 'certDigest', 'certLifetime'].map(key =>
			[key, () => createCertificate?.input.checked === true ? newCertificate.values()[key] : undefined])),
	}, async execute(body) {
		const fail = (name, message) => { throw new RequestError(422, {message, fields: {[name]: message}}); };
		if (creating && body.password === '') fail('password', 'Enter a password.');
		if (body.createCert && newCertificate?.ready && body.certName === '') fail('certName', 'Enter a descriptive name.');
		if (body.createCert && newCertificate && !newCertificate.ready) fail('createCert', 'Create a certificate authority first, or untick this option.');
		if (body.password !== body.passwordConfirm) fail('passwordConfirm', 'The passwords do not match.');
		try {
			const receipt = await api.request(descriptor.path, {method: descriptor.method, command: 'saveAccountUser', body, signal});
			if (!signal.aborted) await hooks.saved({...receipt, name: body.name});
		} catch (error) {
			reload.hidden = error?.status !== 409;
			throw error;
		}
	}});
	return form;
}

// ---- Groups -----------------------------------------------------------------------------------------------------

async function groupsTab(context) {
	const {content, api, signal, ops, announce} = context;
	const state = {...readFilters(), data: await api.request(base + '/groups', {signal})};
	if (signal.aborted) return;
	const sectionNode = el('section');
	const heading = node('div', undefined, 'section-title');
	heading.append(el('h2', message('Groups')));
	const add = kind => addButton(message('Add group'), event => openGroupEditor(context, null, event.currentTarget, refresh, () => state.data.revision), kind);
	const launch = ops.saveAccountGroup ? add() : null;
	if (launch) {
		launch.dataset.action = 'add-group';
		heading.append(launch);
	}
	const controls = listControls(state, change, 'Search groups…');
	const count = node('p', undefined, 'quiet');
	count.setAttribute('role', 'status');
	const wrap = tableFrame();
	const table = el('table');
	table.setAttribute('aria-label', message('Groups'));
	headerRow(table, ['Group name', 'Description', 'Member Count', visuallyHidden('Actions')]);
	const body = table.createTBody();
	wrap.append(table);
	const empty = el('div');
	const nav = pager(state, change, 'Group pages');
	sectionNode.append(heading, controls.toolbar, count, wrap, empty, nav.box);
	content.append(sectionNode);

	function matches(group) {
		const needle = state.search.trim().toLowerCase();
		return needle === '' || [group.name, group.description].join(' ').toLowerCase().includes(needle);
	}

	function change() { render(); keepFilters(state); }

	function render() {
		const all = state.data.groups ?? [];
		const groups = all.filter(matches);
		const pages = Math.max(1, Math.ceil(groups.length / PAGE_SIZE));
		state.page = Math.min(Math.max(0, state.page), pages - 1);
		body.replaceChildren();
		for (const group of groups.slice(state.page * PAGE_SIZE, (state.page + 1) * PAGE_SIZE)) body.append(groupRow(group));
		count.textContent = groups.length === all.length ? all.length + (all.length === 1 ? ' group' : ' groups') : groups.length + ' of ' + all.length + ' groups';
		wrap.hidden = groups.length === 0;
		empty.hidden = groups.length !== 0;
		empty.replaceChildren(all.length === 0 ? emptyState(message('No groups.'), undefined, ops.saveAccountGroup ? add('secondary') : undefined)
			: emptyState(message('No matching groups.')));
		nav.update(pages);
	}

	function groupRow(group) {
		const tr = el('tr');
		tr.dataset.group = group.name;
		const name = tr.insertCell();
		name.append(node('strong', group.name));
		if (group.scope === 'system') name.append(' ', badge('System', 'info', 'Scope: system'));
		else if (group.scope === 'remote') name.append(' ', badge('Remote', 'group', 'Scope: remote'));
		tr.insertCell().append(group.description ?? '');
		tr.insertCell().append(String(group.memberCount ?? (group.members ?? []).length));
		const actions = tr.insertCell();
		const box = node('div', undefined, 'fs-actions');
		const writable = group.canEdit && !!ops.saveAccountGroup;
		const edit = button(writable ? 'Edit' : 'View', () => openGroupEditor(context, group.name, edit, refresh, () => state.data.revision, writable));
		edit.setAttribute('aria-label', (writable ? 'Edit ' : 'View ') + group.name);
		edit.dataset.action = 'edit';
		asIconButton(edit, writable ? 'edit' : 'info');
		box.append(edit);
		if (ops.saveAccountGroup) {
			const copy = button(message('Copy'), () => openGroupEditor(context, group.name, copy, refresh, () => state.data.revision, true, true));
			copy.setAttribute('aria-label', message('Copy ') + group.name);
			copy.dataset.action = 'copy';
			copy.disabled = group.scope === 'system' && group.name === ALL_GROUP;
			asIconButton(copy, 'copy');
			box.append(copy);
		}
		if (ops.deleteAccountGroups) {
			const remove = button(message('Delete'), () => confirmCommand(context, {title: 'Delete group', lead: 'Delete this group?', items: [group.name],
				descriptor: ops.deleteAccountGroups, command: 'deleteAccountGroups', body: {revision: state.data.revision, names: [group.name]},
				confirmLabel: 'Delete', opener: remove, done: async receipt => { announce(receipt.message); await refresh(); }}));
			remove.setAttribute('aria-label', message('Delete ') + group.name);
			remove.dataset.action = 'delete';
			style(remove, 'button.danger');
			remove.disabled = !group.canDelete;
			if (remove.disabled) remove.title = message('System groups and protected groups cannot be deleted.');
			asIconButton(remove, 'delete', 'danger');
			box.append(remove);
		}
		actions.append(box);
		return tr;
	}

	async function refresh(focus) {
		state.data = await api.request(base + '/groups', {signal});
		if (signal.aborted) return;
		render();
		if (focus) body.querySelector('tr[data-group="' + CSS.escape(focus.name) + '"] [data-action="' + focus.action + '"]')?.focus();
		else (launch ?? controls.search).focus();
	}
	render();
}

async function openGroupEditor(context, name, opener, refresh, listRevision, editable = true, copy = false) {
	const {api, signal, ops, announce, permissions} = context;
	const creating = name === null || copy;
	const title = name === null ? 'Add group' : copy ? 'Copy group ' + name : (editable ? 'Edit group ' : 'Group ') + name;
	const {dialog, inner} = dialogShell(context, title, opener, true);
	const load = async () => {
		let detail;
		let users;
		try {
			detail = name === null ? {name: '', description: '', scope: 'local', members: [], privileges: [], canEdit: true}
				: await api.request(base + '/groups/detail', {signal, query: new URLSearchParams({name: name})});
			users = Array.isArray(detail.availableUsers) ? detail.availableUsers
				: permissions.userManager ? (await api.request(base + '/users', {signal})).users.map(user => user.name) : [];
		} catch (error) { if (!signal.aborted) failure(inner, dialog, error); return; }
		if (signal.aborted) return;
		const revision = {value: detail.revision ?? listRevision()};
		if (creating) {
			try { revision.value = (await api.request(base + '/groups', {signal})).revision; }
			catch (error) { if (!signal.aborted) failure(inner, dialog, error); return; }
		}
		inner.replaceChildren(groupForm(context, detail, users, {creating, copy, source: name, revision, close: () => dialog.close(), reload: load, opener,
			fetchDetail: () => api.request(base + '/groups/detail', {signal, query: new URLSearchParams({name: detail.name})}),
			editable: editable && detail.canEdit !== false && !!ops.saveAccountGroup,
			saved: async receipt => { announce(receipt.message); dialog.close(); await refresh(creating ? undefined : {name, action: 'edit'}); }}));
		inner.querySelector('input:not([disabled]), textarea:not([disabled])')?.focus();
	};
	await load();
}

function groupForm(context, detail, users, hooks) {
	const {ops, api, signal} = context;
	const {creating, copy, editable, revision} = hooks;
	const descriptor = ops.saveAccountGroup;
	const form = el('form');
	form.setAttribute('aria-label', message('Group properties'));
	const system = !copy && detail.scope === 'system';
	const fixed = !copy && (detail.name === ALL_GROUP || detail.gid === '1998' || detail.fixedMembership === true);
	const prefix = 'um-group-';

	const props = section('Group Properties');
	const grid = node('div', undefined, 'um-form');
	const name = field(grid, '*Group name', textInput(prefix + 'name', copy ? '' : detail.name), 'name');
	name.dataset.computed = 'name';
	name.readOnly = system;
	name.maxLength = 64;
	let scope;
	if (system) {
		scope = textInput(prefix + 'scope', 'system');
		scope.readOnly = true;
	} else {
		scope = el('select');
		scope.id = prefix + 'scope';
		scope.add(new Option('Local', 'local'));
		scope.add(new Option('Remote', 'remote'));
		scope.value = detail.scope === 'remote' ? 'remote' : 'local';
	}
	scope.dataset.computed = 'scope';
	field(
		grid, '*Scope', scope, 'scope',
		system ? [] : [
		'Warning: Changing this setting may affect the local groups file, in which case a reboot may be required for the changes to take effect.']);
	const description = field(grid, 'Description', textInput(prefix + 'description', detail.description), 'description', ['Group description, for administrative information only']);
	description.dataset.computed = 'description';
	props.append(grid);
	form.append(props);

	const membership = section('Group membership');
	const selected = new Set(detail.members ?? []);
	const available = [...new Set([...users, ...selected])];
	let list = null;
	if (fixed) {
		membership.append(node('p', 'Every user belongs to this group.', 'quiet'));
	} else {
		list = checkList(prefix + 'members', 'Users', available, selected, {empty: 'No users are defined.'});
		list.group.dataset.computed = 'members';
		const remoteNote = node('p', 'A remote group takes its members from the authentication server, so it has no local members.', 'quiet');
		const showMembers = () => {
			const remote = scope.value === 'remote';
			remoteNote.hidden = !remote;
			list.group.hidden = remote;
			for (const box of list.boxes.values()) box.disabled = remote;
		};
		scope.addEventListener('change', showMembers);
		membership.append(remoteNote, list.group, errorOutput('members'));
		showMembers();
	}
	form.append(membership);

	if (!creating || copy) {
		const assigned = section('Assigned Privileges');
		const holder = node('div', undefined, 'um-privileges-holder');
		holder.append(privilegeTable(context, detail, {target: 'group', name: detail.name, canEdit: editable && !creating, copied: copy, revision,
			opener: hooks.opener, fetchDetail: hooks.fetchDetail, announce: message => context.announce(message)}));
		if (copy) assigned.append(node('p', 'A copy starts with the privileges of ' + detail.name + '.', 'quiet'));
		assigned.append(holder);
		form.append(assigned);
	}

	const summary = errorOutput();
	const reload = button(message('Reload'), () => hooks.reload());
	reload.hidden = true;
	const submit = creating ? addButton(message('Add group')) : el('button', message('Save'));
	submit.type = 'submit';
	submit.disabled = true;
	const cancel = button(editable ? 'Cancel' : 'Close', hooks.close);
	form.append(summary, actionRow(reload, cancel, submit));
	if (!editable || !descriptor) {
		for (const control of form.querySelectorAll('input, select')) if (control.closest('.um-privileges') === null) control.disabled = true;
		submit.remove();
		if (!descriptor) form.append(node('p', 'Your key can view but not change groups.', 'quiet'));
		return form;
	}
	registerForm(form, {descriptor, signal, computed: {
		revision: () => revision.value, existing: () => creating ? '' : detail.name, name: () => name.value.trim(), description: () => description.value.trim(),
		scope: () => scope.value, members: () => list && scope.value !== 'remote' ? list.values() : [],
	}, async execute(body) {
		try {
			const receipt = await api.request(descriptor.path, {method: descriptor.method, command: 'saveAccountGroup', body, signal});
			if (signal.aborted) return;
			let message = receipt.message;
			const copied = detail.directPrivileges ?? [];
			if (copy && copied.length && ops.addAccountPrivileges) {
				try {
					const added = await api.request(ops.addAccountPrivileges.path, {method: 'PUT', command: 'addAccountPrivileges', signal,
						body: {revision: receipt.revision, target: 'group', name: body.name, privileges: copied}});
					message = receipt.message + ' ' + added.message;
				} catch (error) {
					message = receipt.message + ' The privileges were not copied: ' + (error?.message ?? 'the change was refused.');
				}
			}
			if (!signal.aborted) await hooks.saved({...receipt, message});
		} catch (error) {
			reload.hidden = error?.status !== 409;
			throw error;
		}
	}});
	return form;
}

// ---- Change password --------------------------------------------------------------------------------------------

function passwordTab(context) {
	const {content, api, signal, ops, announce} = context;
	const descriptor = ops.changeOwnPassword;
	const sectionNode = el('section');
	sectionNode.append(el('h2', message('Change Password')));
	sectionNode.append(
		node(
		'p',
		'This page changes the password for the current user in the local configuration. This affects all services which utilize the Local Authentication database (User Manager).'),
		node('p', 'This page cannot change passwords for users from other authentication sources such as LDAP or RADIUS.', 'quiet'));
	if (!descriptor) {
		const note = node('p', 'The current user is read-only and cannot change the configuration.', 'um-note');
		note.setAttribute('role', 'note');
		sectionNode.append(note);
		content.append(sectionNode);
		return;
	}
	const form = el('form');
	form.setAttribute('aria-label', message('Change password'));
	const grid = node('div', undefined, 'um-form');
	grid.append(el('span', message('Database')), node('p', 'Local Authentication'));
	const current = field(grid, '*Current password', textInput('um-pw-current', '', 'password'), 'current', ['Your current password confirms that you are the account owner.']);
	current.autocomplete = 'current-password';
	const next = field(grid, '*Password', textInput('um-pw-new', '', 'password'), 'new', ['Enter a new password.', PASSWORD_HINT]);
	const confirm = field(grid, '*Confirmation', textInput('um-pw-confirm', '', 'password'), 'confirm', ['Type the new password again for confirmation.']);
	const summary = errorOutput();
	const submit = el('button', message('Save'));
	submit.type = 'submit';
	submit.disabled = true;
	form.append(grid, summary, actionRow(submit));
	sectionNode.append(form);
	content.append(sectionNode);
	registerForm(form, {descriptor, signal, computed: {current: () => current.value, new: () => next.value, confirm: () => confirm.value},
		async execute(body) {
			if (body.new !== body.confirm) throw new RequestError(422, {message: 'The passwords do not match.', fields: {confirm: 'The passwords do not match.'}});
			const receipt = await api.request(descriptor.path, {method: descriptor.method, command: 'changeOwnPassword', body, signal});
			if (signal.aborted) return;
			current.value = next.value = confirm.value = '';
			announce(receipt.message);
			const done = node('p', receipt.message, 'um-note');
			done.setAttribute('role', 'status');
			form.querySelector('.um-note')?.remove();
			form.prepend(done);
			current.focus();
		}});
}
