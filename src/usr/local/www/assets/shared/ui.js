/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// The one place that knows how the WebUI looks. Pages ask for roles (a field, a secondary button, an error line); this map
// turns each role into the classes of the active component set. Another look is a different map plus a different theme.css.
// Pages and shared code never write component class names themselves.
import {actionIcon, icon, icon as glyph, iconForTitle} from './icons.js';
import {Dialog, Drawer, Menu, Popover, Tooltip} from './bootstrap.js';
import {elementText, message as translated, formatDate, formatTime} from './language.js';

export const theme = Object.freeze({
	button: 'btn-solid theme-primary',
	'button.secondary': 'btn-outline theme-secondary',
	'button.danger': 'btn-outline theme-danger',
	'button.small': 'btn-sm',
	field: 'mb-5',
	label: 'form-label',
	input: 'form-control',
	select: 'form-control',
	check: 'check',
	radio: 'radio',
	// `form-check` is a FreeSense hook (Bootstrap 6 has no such class): the row grid in app.css and the form-grid tests select on it.
	checkField: 'form-check',
	checkLabel: '',
	hint: 'form-text',
	error: 'invalid-feedback',
	invalid: 'is-invalid',
	inputGroup: 'input-group',
	fieldset: 'mb-5',
	legend: 'fs-md fw-semibold',
	table: 'table table-sm table-hover align-middle',
	tableWrap: 'table-responsive',
	tabs: 'nav nav-tabs mb-5',
	tab: 'nav-link',
	actions: 'd-flex flex-wrap gap-3',
	quiet: 'fg-2',
	listItem: 'd-flex flex-wrap align-items-center gap-3 mb-3',
	notice: 'alert theme-info',
	rowActions: 'fs-actions',
	iconButton: 'fs-icon-btn',
	badge: 'fs-badge',
	toolbar: 'fs-toolbar',
	empty: 'fs-empty'
});

export function style(node, ...roles) {
	for (const role of roles) {
		if (!Object.hasOwn(theme, role)) throw new Error('Unknown interface role: ' + role);
		node.classList.add(...theme[role].split(' ').filter(Boolean));
	}
	return node;
}

export function el(tag, text) {
	const item = document.createElement(tag);
	if (text !== undefined) item.textContent = elementText(tag, text);
	return item;
}

// kind: '' (primary action), 'secondary' or 'danger'.
export function button(label, activate, kind = 'secondary') {
	const control = el('button', translated(label));
	control.type = 'button';
	style(control, kind ? 'button.' + kind : 'button', 'button.small');
	if (!kind) control.classList.remove(theme['button.small']);
	if (activate) control.addEventListener('click', activate);
	return control;
}

/** A list creation command; use the secondary variant for the same action in an empty state. */
export function addButton(label, activate, kind = '') {
	const control = button(label, activate, kind);
	control.prepend(icon('add'), document.createTextNode(' '));
	return control;
}

export function choices(spec, value, labels) {
	const control = el('select');
	for (const choice of spec.choices) control.add(new Option(labels?.[choice] ?? choice, choice));
	control.value = value ?? '';
	return control;
}

// Give a form control its role classes from what it is. Hidden inputs and controls styled by a caller are left alone.
export function control(node) {
	if (node instanceof HTMLSelectElement) return style(node, 'select');
	if (node instanceof HTMLTextAreaElement) return style(node, 'input');
	if (node instanceof HTMLInputElement) {
		// A switch is drawn by its wrapper (switchRow); the checkbox look would sit on top of it.
		if (node.type === 'hidden' || node.getAttribute('role') === 'switch') return node;
		return style(node, node.type === 'checkbox' ? 'check' : node.type === 'radio' ? 'radio' : 'input');
	}
	return node;
}

let serial = 0;
// A checkbox that is an on/off setting is shown as a switch (role="switch"; the look is the input's own, see appearance.css), with
// the label beside it. `pick: true` keeps the plain checkbox for one choice of a list or a row selection.
export function toSwitch(input) {
	input.setAttribute('role', 'switch');
	input.removeAttribute('class');
	return input;
}

export function labeled(container, label, field, {pick = false} = {}) {
	const wrapper = el('div');
	const isCheck = field instanceof HTMLInputElement && ['checkbox', 'radio'].includes(field.type);
	const isSwitch = isCheck && field.type === 'checkbox' && !pick;
	field.id ||= 'field-' + (++serial);
	const text = el('label', translated(label));
	text.htmlFor = field.id;
	if (isSwitch) toSwitch(field);
	control(field);
	if (isCheck) {
		wrapper.dataset.field = ''; style(wrapper, 'checkField'); style(text, 'checkLabel');
		if (isSwitch) wrapper.dataset.switch = '';
		wrapper.append(field, text);
	} else {
		wrapper.dataset.field = ''; style(wrapper, 'field'); style(text, 'label');
		wrapper.append(text, field);
	}
	container.append(wrapper);
	return field;
}

// Several controls that make up one value, side by side under one label. The first control keeps the label.
export function inputGroup(...controls) {
	const group = style(el('div'), 'inputGroup');
	group.dataset.inputGroup = '';
	for (const node of controls) group.append(control(node));
	return group;
}

// Repeatable rows of the 1.2 look: the label once in the label column, column headers above the rows, one grid per row, a
// trash button per row and an outline "+ Add" button below, help text under the list. Callers fill `list` with repeatRow()s and
// keep their own read()/validation. `columns` are the visible headings (none for a single unlabeled column); the row cells keep
// their own (visually hidden) labels so assistive technology and tests still address "Name 2". `actionSlots` is how many icon
// buttons a row carries (remove, plus move up/down where order matters).
export function repeater(label, {columns = [], addLabel = translated('Add'), addName = translated('Add item'), actionSlots = 1, help, activate, emptyText = translated('Nothing added yet.')} = {}) {
	const group = el('div');
	group.setAttribute('role', 'group');
	group.dataset.repeat = '';
	group.id ||= 'repeat-' + (++serial);
	const name = el('span', label);
	name.dataset.repeatLabel = '';
	name.id = group.id + '-label';
	group.setAttribute('aria-labelledby', name.id);
	group.style.setProperty('--repeat-cols', String(Math.max(1, columns.length)));
	group.style.setProperty('--repeat-actions', actionSlots * 2.1 + 'rem');
	const body = el('div');
	body.dataset.repeatBody = '';
	const head = el('div');
	head.dataset.repeatHead = '';
	head.setAttribute('aria-hidden', 'true');
	for (const title of columns) head.append(el('span', title));
	head.hidden = columns.length < 2;
	const list = el('div');
	list.dataset.repeatList = '';
	const foot = el('div');
	foot.dataset.repeatFoot = '';
	const add = addButton(addLabel, activate, 'secondary');
	add.setAttribute('aria-label', addName);
	foot.append(add);
	if (help) foot.append(hint(help));
	const none = el('p', emptyText);
	none.dataset.repeatEmpty = '';
	body.append(head, list, none, foot);
	group.append(name, body);
	// Where the column headings are hidden (narrow screens, theme.css) every cell names itself from data-caption.
	if (columns.length > 1) new MutationObserver(records => {
		for (const record of records) for (const row of record.addedNodes) if (row instanceof HTMLElement) {
			[...row.children].filter(cell => !cell.matches('.fs-actions')).forEach((cell, index) => { if (columns[index]) cell.dataset.caption = columns[index]; });
		}
	}).observe(list, {childList: true});
	return {group, list, foot, add, head, label: name};
}

// One row of a repeater: the cells in column order, then the row's action buttons.
export function repeatRow(cells, ...buttons) {
	const row = el('div');
	row.dataset.repeatRow = '';
	for (const cell of cells) row.append(cell);
	if (buttons.length) row.append(rowActions(...buttons));
	return row;
}

// A control that is only an icon (Font Awesome through icons.js). It always has an accessible name and a tooltip.
// kind: 'secondary' (default) or 'danger' (red on hover).
export function iconButton(name, label, activate, kind = 'secondary') {
	label = translated(label);
	const control = style(el('button'), 'iconButton');
	control.type = 'button';
	control.append(icon(name));
	control.setAttribute('aria-label', label);
	control.title = label;
	new Tooltip(control, {placement: 'top', trigger: 'hover focus', customClass: 'fs-icon-tooltip'});
	if (kind === 'danger') control.dataset.danger = '';
	if (activate) control.addEventListener('click', activate);
	return control;
}

// Turn an existing button (for example the submit button of a delete form) into a row-action icon button. Its text becomes the
// accessible name unless it already has an aria-label, so tests and assistive technology still find "Delete x".
export function asIconButton(control, name, kind = 'secondary') {
	const label = control.getAttribute('aria-label') || control.textContent.trim();
	for (const cls of [...control.classList]) if (cls === 'btn' || cls.startsWith('btn-')) control.classList.remove(cls);
	style(control, 'iconButton');
	control.replaceChildren(icon(name));
	control.setAttribute('aria-label', label);
	if (!control.title) control.title = label;
	if (kind === 'danger') control.dataset.danger = '';
	return control;
}

// Every action control shows an icon (planning/page-design.md section 7, "Actions"). A button or link-button gets the icon of its
// verb in front of its text; a text action in a table row (Edit, Delete, Copy, Enable ...) becomes the icon button of the row, named
// with the row ("Edit WAN"), grouped with its sisters in one right-aligned `.fs-actions`. Plain links in a sentence stay text.
// The watcher in diagnostic-filters.js calls this for every control that enters the page, so no page has to remember it.
const iconless = '.route-sort, [data-chip], [aria-pressed], [aria-expanded], [aria-haspopup], [aria-current], th, [data-rest-api-explorer], [data-unstyled], .fs-select, [role="tab"], [role="menuitem"], [role="option"], [role="combobox"], [data-tabs-more], .popover, .fs-toast, [data-help-popover], summary, [data-pill-tabs], [data-tabs], [data-page-tabs], [data-accordion-tools], nav';
export function iconifyAction(node) {
	if (node.dataset.iconified !== undefined || node.matches('.fs-icon-btn') || node.closest(iconless)) return;
	if (node.querySelector(':scope > i, :scope > svg, :scope > .fa-solid')) return;
	const inCell = Boolean(node.closest('td'));
	const buttonLook = node.matches('button, .btn, .btn-solid, .btn-outline');
	const text = node.textContent.trim();
	// A link that stands alone in its block ("Configure gateways", "View gateway status") is a "go to that page" control: a button.
	if (!buttonLook && !inCell && node.matches('a[data-page]') && text && !node.closest('nav, [data-breadcrumb], .menu, [data-page-header], [data-page-actions]')
		&& (node.parentElement?.id === 'content' || node.parentElement?.textContent.trim() === text)) {
		node.dataset.iconified = '';
		node.className = 'btn-outline theme-secondary btn-sm';
		node.prepend(icon(actionIcon(text) ?? 'next'), document.createTextNode(' '));
		return;
	}
	if (!buttonLook && !inCell) return; // a link in a sentence or the menu stays text
	// The name of the row in its first column stays a link (an interface called SYNC is not the verb).
	if (!buttonLook && inCell && node.closest('td') === node.closest('tr')?.cells[0]) return;
	const name = actionIcon(text);
	if (!name) return;
	node.dataset.iconified = '';
	if (!inCell || node.closest('[data-form-actions], dialog')) {
		node.prepend(icon(name), document.createTextNode(' '));
		return;
	}
	// A row action: the icon button of the row, named with the row.
	const first = node.closest('tr')?.querySelector('th, td');
	const row = (first?.matches(':has(input[type="checkbox"])') ? first.nextElementSibling : first)?.textContent.trim().split(String.fromCharCode(10))[0].slice(0, 40) ?? '';
	const bare = text.split(/\s+/).length <= 2 && !node.hasAttribute('aria-label') && !text.toLowerCase().includes(row.toLowerCase());
	const label = node.getAttribute('aria-label') || (bare && row ? text + ' ' + row : text);
	for (const cls of [...node.classList]) if (cls === 'btn' || cls.startsWith('btn-') || cls.startsWith('theme-')) node.classList.remove(cls);
	style(node, 'iconButton');
	node.replaceChildren(icon(name));
	node.setAttribute('aria-label', label);
	node.title = label;
	if (name === 'delete') node.dataset.danger = '';
	const cell = node.closest('td');
	// The actions sit in one wrapper the page made: it becomes the row's action group once all of them are icon buttons.
	const wrapper = node.parentElement?.matches('form') ? node.parentElement.parentElement : node.parentElement;
	if (wrapper !== cell && wrapper.matches('div, span') && [...wrapper.children].every(child => child.matches('.fs-icon-btn, form:has(> .fs-icon-btn)'))) {
		wrapper.className = '';
		style(wrapper, 'rowActions');
		dangerLast(wrapper);
		return;
	}
	const group = [...cell.children].filter(child => child.matches('.fs-icon-btn, form:has(> .fs-icon-btn), .fs-actions'));
	if (group.length && !cell.querySelector(':scope > .fs-actions')) {
		const holder = rowActions();
		group[0].before(holder);
		holder.append(...group);
	}
	const holder = cell.querySelector(':scope > .fs-actions');
	if (holder) dangerLast(holder);
}

// The destructive action of a row is its last one.
function dangerLast(holder) {
	const danger = child => child.matches('[data-danger]') || child.querySelector('[data-danger]') ? 1 : 0;
	holder.append(...[...holder.children].sort((a, b) => danger(a) - danger(b)));
}

// A link that looks like a row-action icon button (edit, view). `label` is its accessible name.
export function iconLink(name, label, href) {
	label = translated(label);
	const link = style(el('a'), 'iconButton');
	link.href = href;
	link.dataset.page = '';
	link.append(icon(name));
	link.setAttribute('aria-label', label);
	link.title = label;
	return link;
}

// The icon buttons of one table or repeater row, grouped on the right.
export function rowActions(...buttons) {
	const group = style(el('span'), 'rowActions');
	group.append(...buttons);
	return group;
}

// A small status pill. tone: pass, block, reject, warn, info or neutral. The text says it; colour only backs it up.
export function badge(text, tone = 'neutral') {
	const item = style(el('span', translated(text)), 'badge');
	item.dataset.badge = tone;
	return item;
}

// The strip above a table: title, search, selects, count and buttons. Children are placed in order; `fill()` pushes the rest right.
export function toolbar(...nodes) {
	const bar = style(el('div'), 'toolbar');
	bar.dataset.toolbar = '';
	bar.append(...nodes);
	return bar;
}

export function toolbarFill() {
	const spacer = el('span');
	spacer.dataset.toolbarFill = '';
	return spacer;
}

// "12 entries" style count for a toolbar; call .update(n) when filters change.
export function countLabel(unit, units = unit + 's') {
	const output = el('span');
	output.dataset.count = '';
	output.setAttribute('role', 'status');
	output.update = count => { output.textContent = count + ' ' + translated(count === 1 ? unit : units); };
	return output;
}

// A search field with a magnifier inside the box (Bootstrap form adornment). `label` is its accessible name.
// Returns {box, input}.
export function searchField(label, placeholder) {
	const box = el('label');
	box.className = 'form-control form-adorn';
	box.dataset.search = '';
	const mark = el('span');
	mark.className = 'form-adorn-icon';
	mark.setAttribute('aria-hidden', 'true');
	mark.append(icon('search'));
	const input = el('input');
	input.type = 'search';
	input.className = 'form-ghost';
	input.setAttribute('aria-label', label);
	input.placeholder = placeholder;
	box.append(mark, input);
	return {box, input};
}

// A state pill with a dot for a page header. tone: pass, warn, block or neutral. The text says the state; the dot backs it up.
export function statusPill(text, tone = 'neutral') {
	const pill = el('span', translated(text));
	pill.dataset.statusPill = tone;
	return pill;
}

// The message shown instead of an empty table: one line, optional second line, optional action button. `iconName` puts the
// concept icon in a tile above it.
export function emptyState(text, detail, action, iconName) {
	const box = style(el('div'), 'empty');
	box.dataset.empty = '';
	// The tile shows the concept icon the caller names, else the page's own icon from its header.
	const tile = el('span');
	tile.dataset.emptyIcon = '';
	const pageIcon = document.querySelector('#workspace [data-page-icon]');
	if (iconName) tile.append(icon(iconName));
	else if (pageIcon) tile.append(Object.assign(el('i'), {className: pageIcon.className}));
	else tile.append(icon('table'));
	tile.firstChild.setAttribute('aria-hidden', 'true');
	box.append(tile);
	box.append(el('strong', translated(text)));
	if (detail) box.append(el('span', translated(detail)));
	if (action) box.append(action);
	return box;
}

// Previous / Page n of m / Next. `show(page)` is called with the target page; hidden when there is a single page.
export function pager(page, last, show) {
	const bar = style(el('div'), 'toolbar');
	bar.dataset.pager = '';
	if (last <= 1 && page <= 1) { bar.hidden = true; return bar; }
	const previous = button(translated('Previous page'), () => show(page - 1));
	const next = button(translated('Next page'), () => show(page + 1));
	previous.disabled = page <= 1; next.disabled = page >= last;
	bar.append(previous, el('span', translated('Page {page} of {last}', {page, last})), next);
	return bar;
}

export function fieldset(title) {
	const group = style(el('fieldset'), 'fieldset');
	if (title !== undefined) group.append(style(el('legend', translated(title)), 'legend'));
	return group;
}

export function errorOutput(name) {
	const output = style(el('p'), 'error');
	output.setAttribute('role', 'alert');
	if (name) output.dataset.errorFor = name;
	else output.dataset.formError = '';
	return output;
}

export function hint(text) {
	return style(el('p', translated(text)), 'hint');
}

// A status or explanatory line that belongs to a field or a panel (a value kept, free memory, "Saved. ..."): a small icon, then the text, in the
// control column under the field it belongs to. tone: 'info' (default) or 'warn'.
export function note(text, tone = 'info') {
	const line = el('p', translated(text));
	line.dataset.note = tone;
	return line;
}

// Help that fits one line stays visible (110 characters at most); longer help moves into a `?` popover (click, Enter/Space,
// Esc closes). The text is set as plain text, never markup.
export const helpLimit = 110;
export function helpNote(text, label = 'Help') {
	if (text.length <= helpLimit) return hint(text);
	const trigger = el('button');
	trigger.type = 'button';
	trigger.dataset.helpPopover = '';
	trigger.setAttribute('aria-label', label);
	trigger.append(icon('help'));
	const popover = new Popover(trigger, {content: text, trigger: 'click', placement: 'top'});
	trigger.addEventListener('keydown', event => { if (event.key === 'Escape') popover.hide(); });
	return trigger;
}

// Help for one form row: one line stays under the control; longer help becomes a small ? after the row's label text.
export function fieldHelp(row, text, title = '') {
	// The ? stays outside the <label> (its name must not join the field's label); CSS sets it at the end of the label column.
	const note = helpNote(translated(text), translated('Help'));
	if (note.dataset.helpPopover !== undefined) note.dataset.fieldHelp = '';
	else {
		note.id ||= 'help-' + (++serial);
		const field = row.querySelector('input, select, textarea');
		if (field) field.setAttribute('aria-describedby', [field.getAttribute('aria-describedby'), note.id].filter(Boolean).join(' '));
	}
	row.append(note);
	return note;
}

// The button row of a dialog (button-rows rule): one row, right-aligned, Cancel or Close first and the primary action last.
export function modalFooter(...buttons) {
	const row = el('div');
	row.dataset.modalFooter = '';
	row.append(...buttons);
	return row;
}

// Put Cancel before the submit button in the action row of a form that sits in a dialog (settingsForm builds that row).
export function formCancel(form, close, label = translated('Cancel')) {
	const cancel = button(label, close);
	cancel.classList.remove(theme['button.small']); // as high as the submit button beside it
	form.querySelector('[data-form-actions] [type="submit"]').before(cancel);
	return cancel;
}

// The action row at the end of a hand-built form: Cancel or Back first, the submit button last, then the form's error line.
export function formActions(...nodes) {
	const bar = cardFooter();
	bar.dataset.formActions = '';
	for (const node of nodes) {
		if (node instanceof HTMLButtonElement && node.type === 'submit') style(node, 'button');
		else if (node instanceof HTMLAnchorElement) node.classList.remove(theme['button.small']);
	}
	bar.append(...nodes, errorOutput());
	return bar;
}

export function actions() {
	return style(el('div'), 'actions');
}

export function tableWrap(table) {
	style(table, 'table');
	const wrap = style(el('div'), 'tableWrap');
	wrap.dataset.tableWrap = '';
	wrap.append(table);
	return wrap;
}

export function tabs(label) {
	const navigation = style(el('nav'), 'tabs');
	navigation.dataset.tabs = '';
	navigation.setAttribute('aria-label', translated(label));
	return navigation;
}

export function tab(title, href) {
	const link = style(el('a', translated(title)), 'tab');
	link.href = href;
	return link;
}

export function markInvalid(field, invalid) {
	if (invalid) { field.setAttribute('aria-invalid', 'true'); field.classList.add(theme.invalid); }
	else { field.removeAttribute('aria-invalid'); field.classList.remove(theme.invalid); }
}

// Tabs between the pages of one feature that the navigation payload does not list as a tab group (Optional Packages, sub pages).
// `items`: [{title, href, current, icon}]; each link navigates in place and carries its concept icon.
export function linkTabs(label, items) {
	const navigation = tabs(label);
	for (const item of items) {
		const link = tab(item.title, item.href);
		link.dataset.page = '';
		const glyph = icon(item.icon ?? iconForTitle(item.title));
		glyph.classList.add('fs-tab-icon');
		link.prepend(glyph);
		if (item.current) link.setAttribute('aria-current', 'page');
		navigation.append(link);
	}
	return navigation;
}

// Card pieces of the 1.2 look. The look lives in theme.css on these data attributes; pages pass icon nodes in.
export function iconChip(iconNode) {
	const chip = el('span');
	chip.dataset.iconChip = '';
	if (iconNode) chip.append(iconNode);
	return chip;
}

// The page header of the 1.2 look: title (h1, the focus target after navigation), optional lead text and an actions area.
// The shell's static header uses the same data attributes; `id` lets a caller keep the shell's #page-title.
// Returns the header element; `.title`, `.actions` and `.lead` give the parts.
export function pageHeader(title, {lead, id} = {}) {
	const header = el('header');
	header.dataset.pageHeader = '';
	const heading = el('h1', title);
	heading.tabIndex = -1;
	if (id) heading.id = id;
	const tools = el('div');
	tools.dataset.pageActions = '';
	header.append(heading, tools);
	if (lead) { const text = el('p', lead); text.dataset.pageLead = ''; header.append(text); }
	header.title = heading;
	header.actions = tools;
	return header;
}

// Bottom strip of a card: put it last in the panel, holds the form's buttons or a short note.
export function cardFooter() {
	const footer = el('footer');
	footer.dataset.cardFooter = '';
	return footer;
}

// The page's own buttons and links in the shell header (the pinned page actions). They leave with the page (`signal`).
export function pageActions(signal, ...nodes) {
	const holder = el('div');
	holder.className = 'd-flex flex-wrap align-items-center gap-3';
	holder.dataset.pageOwnActions = '';
	holder.append(...nodes);
	document.querySelector('#workspace [data-page-actions]')?.prepend(holder);
	signal.addEventListener('abort', () => holder.remove(), {once: true});
	return holder;
}

// A list's creation control sits first in the list's own toolbar (the page header keeps the page's own primary action).
export function pageAdd(signal, fallback, control) {
	fallback.prepend(control);
}

// The page introduction of the 2.0 look, in the shell header: the concept icon beside the title and a one-line description under
// it (`iconClass` is the menu entry's Font Awesome classes, or `icon` a registered icon name). The shell calls it for every page and
// the nodes leave with the page (`signal`). Pages never call it themselves; they add their state with pageStatus().
export function pageIntro(signal, {icon: iconName, iconClass, description} = {}) {
	const header = document.querySelector('#workspace [data-page-header]');
	const heading = header?.querySelector('h1');
	if (!heading || signal.aborted) return;
	const added = [];
	if (iconName || iconClass) {
		const mark = iconClass ? Object.assign(el('i'), {className: iconClass}) : icon(iconName);
		mark.setAttribute('aria-hidden', 'true');
		mark.dataset.pageIcon = '';
		heading.before(mark);
		added.push(mark);
	}
	if (description) {
		const lead = el('p', description);
		lead.dataset.pageLead = '';
		heading.after(lead);
		added.push(lead);
	}
	signal.addEventListener('abort', () => { for (const node of added) node.remove(); }, {once: true});
}

// A page's state in the header: a status pill (statusPill), the page's primary action and a divider before Refresh and Help.
// Refresh comes before Help in the DOM, so the keyboard order matches what is seen.
export function pageStatus(signal, {status, action} = {}) {
	if (signal.aborted || !(status || action)) return;
	const divider = el('span');
	divider.dataset.pageDivider = '';
	divider.setAttribute('aria-hidden', 'true');
	pageActions(signal, ...[status, action, divider].filter(Boolean));
}

// A link that looks like a header button and navigates in place.
export function actionLink(label, href, iconName) {
	const link = el('a');
	link.className = 'btn-outline theme-secondary btn-sm';
	link.href = href;
	link.dataset.page = '';
	link.append(icon(iconName), ' ' + label);
	return link;
}

/** A list creation action whose destination can also be opened directly or in a new tab. */
export function addLink(label, href, kind = '') {
	const link = actionLink(label, href, 'add');
	link.className = kind ? theme['button.' + kind] + ' ' + theme['button.small'] : theme.button;
	return link;
}

// A form panel (1.2 look): fieldset with a heading bar (legend), or details with the title as summary when `disclosure`.
// Without a title it is a plain body panel. Rows inside are [data-field] label/input grids (see app.css).
// A settings panel (page-design section 5): header with the concept icon, the title and an optional `?` popover; a muted
// one-line description under it. Help of one line becomes the description; longer help goes into the popover, and its first
// sentence becomes the description when that fits one line. `iconName` overrides the icon the title names.
export function panel(title, disclosure = false, {icon: iconName, description, help, note} = {}) {
	const box = disclosure ? el('details') : el('fieldset');
	box.dataset.formPanel = '';
	if (title !== undefined) {
		const bar = disclosure ? el('summary') : el('legend');
		bar.dataset.panelHeader = '';
		const glyph = icon(iconName ?? iconForTitle(title));
		glyph.dataset.panelIcon = '';
		const name = el('span', translated(title));
		name.dataset.panelTitle = '';
		bar.append(glyph, name);
		if (note) {
			const aside = el('span');
			aside.dataset.panelNote = '';
			aside.append(icon('info'), el('span', translated(note)));
			bar.append(aside);
		}
		let line = description === undefined ? '' : translated(description);
		if (help) {
			const text = translated(String(help));
			if (text.length <= helpLimit) line ||= text;
			else {
				const first = text.match(/^.+?[.!?](?=\s|$)/)?.[0] ?? '';
				if (!line && first.length <= helpLimit) line = first;
				const more = helpNote(text, translated('About this section'));
				more.addEventListener('click', event => event.preventDefault());
				bar.append(more);
			}
		}
		box.append(bar);
		if (line) {
			const lead = el('p', line);
			lead.dataset.panelDescription = '';
			box.append(lead);
		}
	}
	return box;
}

// Remember whether a collapsible panel is open, per page (`key`) and panel (`name`), in this browser.
export function rememberPanel(box, key, name, open = true) {
	const slot = 'fs-accordion:' + key;
	const read = () => {
		try { return JSON.parse(localStorage.getItem(slot) ?? '{}') ?? {}; } catch { return {}; }
	};
	const saved = read()[name];
	box.open = typeof saved === 'boolean' ? saved : open;
	box.addEventListener('toggle', () => {
		try { localStorage.setItem(slot, JSON.stringify({...read(), [name]: box.open})); } catch { /* storage unavailable */ }
	});
	return box;
}

// Collapsible panels like an FAQ page: panels are `panel(title, true)` details. Several may be open; each panel's state is
// remembered per page in the browser; a panel that holds an error or was opened by the caller stays open. Four or more panels get
// "Expand all / Collapse all". Closed panels stay in the DOM, so they still validate and save.
export function accordion(key, panels, {open = [0], toolbar = true} = {}) {
	const storage = 'fs-accordion:' + key;
	let saved = null;
	try { saved = JSON.parse(localStorage.getItem(storage) ?? 'null'); } catch { saved = null; }
	const root = el('div');
	root.dataset.accordion = '';
	const remember = () => {
		try { localStorage.setItem(storage, JSON.stringify(panels.map(item => item.open))); } catch { /* storage unavailable */ }
	};
	panels.forEach((item, index) => {
		item.open = Array.isArray(saved) && typeof saved[index] === 'boolean' ? saved[index] : open.includes(index);
		item.addEventListener('toggle', remember);
	});
	// Expand/Collapse all is a page action (page-design 5a): only for four or more collapsible panels, never inside a modal
	// (a caller building a modal passes toolbar: false; the sweep in tests/web/ui_helpers.py also rejects one in a dialog).
	const collapsible = panels.filter(item => item instanceof HTMLDetailsElement);
	if (toolbar && collapsible.length >= 4) {
		const bar = el('div');
		bar.dataset.accordionTools = '';
		for (const [name, label, state] of [['expand-all', 'Expand all', true], ['collapse-all', 'Collapse all', false]]) {
			bar.append(iconButton(name, translated(label), () => { collapsible.forEach(item => { item.open = state; }); remember(); }));
		}
		root.append(bar);
	}
	root.append(...panels);
	return root;
}

// A panel with a header row: icon chip, title, optional status dot, and an actions area for refresh/more buttons.
export function card(title, {icon, status} = {}) {
	const panel = el('section');
	panel.dataset.card = '';
	const header = el('header');
	header.dataset.cardHeader = '';
	header.append(iconChip(typeof icon === 'string' ? glyph(icon) : icon ?? glyph(iconForTitle(title))));
	const heading = el('h2', translated(title));
	header.append(heading);
	if (status) {
		const dot = el('span');
		dot.dataset.statusDot = status;
		dot.setAttribute('role', 'img');
		dot.setAttribute('aria-label', status);
		header.append(dot);
	}
	const tools = el('div');
	tools.dataset.cardTools = '';
	header.append(tools);
	panel.append(header);
	panel.tools = tools;
	return panel;
}

// A big number over a label, with a coloured icon chip. tone: info, pass, warn, block or neutral.
export function statTile(label, value, {icon, tone = 'neutral'} = {}) {
	const tile = el('div');
	tile.dataset.statTile = tone;
	if (icon) tile.append(iconChip(icon));
	const text = el('div');
	const number = el('strong', String(value));
	text.append(number, el('span', label));
	tile.append(text);
	return tile;
}

// Rounded segmented control for a second row of tabs; links are made with tab().
export function pillTabs(label) {
	const navigation = el('nav');
	navigation.dataset.pillTabs = '';
	navigation.setAttribute('aria-label', label);
	return navigation;
}

// Trail above the page title: [[title, href], ...]; the last entry is the current page.
export function breadcrumb(trail) {
	const navigation = el('nav');
	navigation.dataset.breadcrumb = '';
	navigation.setAttribute('aria-label', 'Breadcrumb');
	const list = el('ol');
	trail.forEach(([title, href], index) => {
		const item = el('li');
		if (href && index < trail.length - 1) { const link = el('a', title); link.href = href; link.dataset.page = ''; item.append(link); }
		else { item.textContent = title; if (index === trail.length - 1) item.setAttribute('aria-current', 'page'); }
		list.append(item);
	});
	navigation.append(list);
	return navigation;
}

// A boxed banner with a tinted background; pass an action button to put it on the right.
// kind: 'info' (default), 'warn', 'error' or 'success'. Errors are announced as alerts.
export function banner(text, action, kind = 'info') {
	const note = el('div');
	note.dataset.banner = kind;
	note.setAttribute('role', kind === 'error' ? 'alert' : 'status');
	note.append(el('p', translated(text)));
	if (action) note.append(action);
	return note;
}

// ---- Overlays: one wrapper per Bootstrap 6 component (Dialog, Drawer, Menu) ----------------------------------------------------
// Pages never construct the Bootstrap classes themselves; they ask for modal(), drawer() or popupMenu(). The look stays ours (theme.css
// and the page stylesheets style the elements; Bootstrap's own .dialog/.drawer classes are not used), Bootstrap brings the behaviour:
// showModal() in the top layer, Esc, backdrop handling, scroll lock, and for menus positioning (Floating UI, written through CSSOM, so the
// CSP stays strict), aria-expanded, outside click and Esc. On top of that the wrappers add what the alpha leaves out: Tab stays inside a
// modal, the focus returns to the opener or, when a re-render replaced it, to what `restore()` names, and menus get roving focus across
// grouped items and role="menu" semantics.

// Bootstrap keeps every instance in a Map until dispose(); overlays whose element has been on the page and is gone are released here.
const overlays = new Set();
function track(node, dispose) {
	for (const entry of overlays) {
		if (entry.node.isConnected) entry.seen = true;
		else if (entry.seen) { overlays.delete(entry); entry.dispose(); }
	}
	const entry = {node, dispose, seen: node.isConnected};
	overlays.add(entry);
	// Builders usually attach the element right after creating it, in the same task.
	if (!entry.seen) setTimeout(() => { entry.seen ||= node.isConnected; }, 0);
	return entry;
}

const tabbable = 'a[href], area[href], button, input:not([type="hidden"]), select, textarea, summary, iframe, [tabindex], [contenteditable="true"]';
// The controls Tab can reach inside `root`, in order, leaving out anything disabled, hidden, inert, closed or inside a nested dialog.
export function tabStops(root) {
	return [...root.querySelectorAll(tabbable)].filter(node => node.tabIndex >= 0 && !node.disabled && !node.closest('[inert]')
		&& node.closest('dialog') === (root instanceof HTMLDialogElement ? root : node.closest('dialog')) && node.getClientRects().length > 0);
}

function visible(node) {
	return node instanceof HTMLElement && node.isConnected && node.checkVisibility({visibilityProperty: true}) && !node.closest('[inert], .menu:not(.show)');
}

/**
 * A modal dialog (Bootstrap Dialog on a native <dialog>), or with `kind: 'drawer'` the side panel (Bootstrap Drawer, end side).
 *
 * Options: `dialog` (reuse an element, for markup in shell.html), `className`, `label` (aria-label) or a heading passed to
 * `labelBy()`; without either the first h2 names the dialog. `host` is where the element goes when it is not on the page yet.
 * `opener` gets the focus back on close (default: whatever had the focus when it opened); when it is gone (a save re-rendered the
 * list) `restore()` may return the replacement. `signal` closes it on navigation. `dismissible` lets a backdrop click close it
 * (Esc always does). `keep` leaves the element in the DOM after closing (static markup); otherwise it is removed and released.
 * `canClose()` may veto a close (for example while a one-time secret is being delivered). `onClose()` runs after it closed.
 * Returns {dialog, open(focus?), close(), labelBy(heading), whenClosed(run), isOpen}.
 */
export function modal({dialog = el('dialog'), kind = 'dialog', className = '', label, host, opener, restore, signal, dismissible = false,
	keep = false, canClose, onClose} = {}) {
	if (className) dialog.classList.add(...className.split(' ').filter(Boolean));
	// The instant class keeps Bootstrap from waiting for a CSS exit transition: our look has an entry fade only (theme.css), and a
	// close that finishes at once keeps "closed, then focus restored, then removed" in one synchronous step.
	dialog.classList.add(kind === 'drawer' ? 'drawer-instant' : 'dialog-instant');
	if (kind === 'drawer') dialog.classList.add('drawer-end');
	dialog.dataset.modal = kind;
	dialog.setAttribute('aria-modal', 'true');
	if (label) dialog.setAttribute('aria-label', label);
	const Component = kind === 'drawer' ? Drawer : Dialog;
	const instance = new Component(dialog, {backdrop: dismissible ? true : 'static', keyboard: true});
	let returnTo = null;
	const closed = onClose ? [onClose] : [];
	const release = () => { instance.dispose(); };
	const entry = track(dialog, release);
	// Bootstrap's events bubble: a modal opened over this one (inside its element) must not run this one's handlers.
	let forced = false;
	if (canClose) dialog.addEventListener('hide.bs.' + kind, event => { if (event.target === dialog && !forced && !canClose()) event.preventDefault(); });
	// Esc closes even where the browser keeps the key (a filled search field clears itself instead of sending the close request).
	dialog.addEventListener('keydown', event => {
		if (event.key !== 'Escape' || event.defaultPrevented || event.isComposing || event.target.closest('dialog') !== dialog) return;
		event.preventDefault();
		void instance.hide();
	});
	// Tab and Shift+Tab wrap inside the modal instead of leaving for the browser's own controls.
	dialog.addEventListener('keydown', event => {
		if (event.key !== 'Tab' || event.altKey || event.ctrlKey || event.metaKey || event.target.closest('dialog') !== dialog) return;
		const stops = tabStops(dialog);
		if (!stops.length) { event.preventDefault(); return; }
		const first = stops[0], last = stops.at(-1), here = document.activeElement;
		if (event.shiftKey && (here === first || here === dialog || !dialog.contains(here))) { event.preventDefault(); last.focus(); }
		else if (!event.shiftKey && (here === last || !dialog.contains(here))) { event.preventDefault(); first.focus(); }
	});
	dialog.addEventListener('hidden.bs.' + kind, event => {
		if (event.target !== dialog) return;
		const here = document.activeElement;
		if (!here || here === document.body || dialog.contains(here) || !visible(here)) {
			// The opener first; when it is gone or cannot take the focus (an item of a menu that has closed), the caller's replacement.
			for (const pick of [() => returnTo, () => restore?.()]) {
				const target = pick();
				if (!visible(target)) continue;
				target.focus({preventScroll: true});
				if (document.activeElement === target) break;
			}
		}
		returnTo = null;
		for (const run of closed) run();
		if (!keep) {
			overlays.delete(entry);
			// After Bootstrap has finished its own hidden handling.
			queueMicrotask(() => { release(); dialog.remove(); });
		}
	});
	const control = {
		dialog,
		get isOpen() { return dialog.open; },
		labelBy(heading) {
			heading.id ||= 'modal-title-' + (++serial);
			dialog.setAttribute('aria-labelledby', heading.id);
			dialog.removeAttribute('aria-label');
			return heading;
		},
		open(focus) {
			if (!dialog.isConnected) (host ?? document.getElementById('content') ?? document.body).append(dialog);
			if (!dialog.hasAttribute('aria-label') && !dialog.hasAttribute('aria-labelledby')) {
				const heading = dialog.querySelector('h1, h2');
				if (heading) control.labelBy(heading);
			}
			if (!dialog.open) {
				const active = document.activeElement;
				returnTo = opener ?? (active instanceof HTMLElement && active !== document.body ? active : null);
				entry.seen = true;
				instance.show(returnTo ?? undefined);
			}
			// showModal() focuses the first focusable control; a caller may name a better one (the first field of a form).
			const target = typeof focus === 'string' ? dialog.querySelector(focus) : focus;
			if (target instanceof HTMLElement) target.focus();
			return control;
		},
		/** Close it; `force` skips the canClose() veto (the explicit "Done" of a delivery). */
		close(force = false) {
			if (!dialog.open) return;
			forced = force;
			void instance.hide();
			forced = false;
		},
		/** Run `run` each time the modal has closed (after the focus went back). */
		whenClosed(run) { closed.push(run); },
	};
	signal?.addEventListener('abort', () => control.close(), {once: true});
	return control;
}

/** The side panel of the shell (the dashboard's Add widget catalogue): a modal() that slides in from the end side. */
export function drawer(options = {}) {
	return modal({dismissible: true, ...options, kind: 'drawer'});
}

const menuKeys = new Map();
window.addEventListener('keydown', event => {
	if (event.defaultPrevented || event.isComposing || !(event.target instanceof Element)) return;
	for (const entry of menuKeys.values()) {
		if (event.target === entry.toggle || entry.panel.contains(event.target)) { entry.keys(event); return; }
	}
}, true);

/**
 * A popup menu (Bootstrap Menu) for `toggle`, showing `panel`. Items are the panel's `.menu-item` descendants (they may sit in
 * role="group" boxes with a heading). `role`: 'menu' (action menus: role="menu" with menuitem children, which the caller marks) or
 * 'none' (a disclosure list of links or buttons that keep their native roles). Opening by click, Enter, Space or ArrowDown focuses
 * the first item, ArrowUp the last; ArrowUp/ArrowDown/Home/End move between items (wrapping), Esc closes and returns the focus to the
 * toggle, Tab closes and moves on, a click outside closes, choosing an item closes it and returns the focus to the toggle unless the
 * action moved it elsewhere. `placement` is a Floating UI placement. Returns {toggle, panel, show(first?), hide(), isOpen, items()}.
 */
export function popupMenu(toggle, panel, {role = 'menu', placement = 'bottom-end', label} = {}) {
	panel.classList.add('menu');
	panel.id ||= 'popup-menu-' + (++serial);
	toggle.dataset.bsToggle = 'menu';
	toggle.setAttribute('aria-expanded', 'false');
	toggle.setAttribute('aria-controls', panel.id);
	if (role === 'menu') {
		toggle.setAttribute('aria-haspopup', 'menu');
		panel.setAttribute('role', 'menu');
		if (label) panel.setAttribute('aria-label', label);
		for (const item of panel.querySelectorAll('.menu-item')) item.tabIndex = -1;
	}
	// Placement keeps Floating UI's offset and sideways shift but not its flip and size steps: a long menu opens below its toggle
	// and the page scrolls to it, as before. Flipped upward on a phone it was cut off at the top of the screen.
	const instance = new Menu(toggle, {menu: panel, placement, offset: [0, 4],
		floatingConfig: config => ({...config, middleware: config.middleware.filter(step => !['flip', 'size'].includes(step.name))})});
	track(toggle, () => { menuKeys.delete(toggle); instance.dispose(); });
	const items = () => [...panel.querySelectorAll('.menu-item')].filter(item => !item.disabled && item.getAttribute('aria-disabled') !== 'true'
		&& !item.closest('[hidden]') && item.getClientRects().length > 0);
	let pending = 'first';
	const isOpen = () => panel.classList.contains('show');
	// Bootstrap focuses the toggle while it opens; the first (or last) item takes the focus right after.
	toggle.addEventListener('show.bs.menu', () => {
		const which = pending;
		pending = 'first';
		queueMicrotask(() => { if (isOpen()) { const list = items(); (which === 'last' ? list.at(-1) : list[0])?.focus(); } });
	});
	// Bootstrap's own key handling is delegated from the document in the capture phase and only knows items that are direct children
	// of the panel; the window listener below runs first and handles the arrow keys for grouped items as well.
	const keys = event => {
		if (event.target === toggle) {
			if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
			event.preventDefault();
			event.stopPropagation();
			if (isOpen()) { const list = items(); (event.key === 'ArrowUp' ? list.at(-1) : list[0])?.focus(); return; }
			pending = event.key === 'ArrowUp' ? 'last' : 'first';
			void instance.show();
			return;
		}
		// Menu items are one Tab stop (roving focus), so Tab leaves the menu; a disclosure list is tabbed through and Bootstrap closes
		// it once the focus has left (its keyup check).
		if (event.key === 'Tab') { if (role === 'menu') void instance.hide(); return; }
		if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key) || event.target.matches('input, select, textarea')) return;
		event.preventDefault();
		event.stopPropagation();
		const list = items(), at = list.indexOf(document.activeElement);
		const next = {ArrowDown: list[(at + 1) % list.length], ArrowUp: list[(at - 1 + list.length) % list.length], Home: list[0], End: list.at(-1)}[event.key];
		next?.focus();
	};
	menuKeys.set(toggle, {toggle, panel, keys});
	panel.addEventListener('click', event => {
		const item = event.target.closest('.menu-item');
		if (!item || !panel.contains(item) || item.disabled) return;
		const here = document.activeElement;
		void instance.hide();
		if ((!here || here === document.body || panel.contains(here)) && visible(toggle)) toggle.focus();
	});
	return {
		toggle, panel, items,
		get isOpen() { return isOpen(); },
		show(which = 'first') { pending = which; void instance.show(); },
		hide() { void instance.hide(); },
	};
}

// ---- Shared list and form components (2026-11-27, requested by the VPN, NTP and DHCP pages) ------------------------------------------
// Each was built page-local first (vpn/openvpn-editor.js, vpn/ipsec-tunnels.js, status/ipsec.js, ...) and lives here now so every page
// shares one look and one keyboard behaviour. Text a caller passes is set as text, never as markup.

/**
 * A multi-select (the 1.2 <select multiple>) as a list of checkboxes in one form row: the label in the label column, the list in the
 * control column. More than eight choices add a filter box; Select all / Clear act on the visible entries; a count says how many are
 * chosen. `choices` is an object (value -> label) or a list of [value, label] pairs in display order; a saved value that is no longer
 * offered stays listed as "(unavailable)" so it is never dropped silently. `read()` returns the chosen values in display order.
 * Returns {group, read, set(values), boxes}. In a settingsForm, pass `multiselectField(choices)` as a field editor.
 */
export function multiselect(label, choices, values = [], {help, filter, name} = {}) {
	const group = el('div');
	group.setAttribute('role', 'group');
	group.dataset.repeat = '';
	group.dataset.multiselect = '';
	if (name) group.dataset.computed = name;
	group.id = 'multiselect-' + (++serial);
	const caption = el('span', label);
	caption.dataset.repeatLabel = '';
	caption.id = group.id + '-label';
	group.setAttribute('aria-labelledby', caption.id);
	const body = el('div');
	body.dataset.repeatBody = '';
	const chosen = new Set((values ?? []).map(String));
	const entries = (Array.isArray(choices) ? choices : Object.entries(choices ?? {})).map(([value, text]) => [String(value), String(text)]);
	for (const value of chosen) {
		if (!entries.some(([key]) => key === value)) entries.push([value, value + ' (' + translated('unavailable') + ')']);
	}
	const list = el('div');
	list.dataset.multiselectList = '';
	const boxes = [];
	for (const [value, text] of entries) {
		const row = el('label');
		row.dataset.multiselectItem = '';
		const box = el('input');
		box.type = 'checkbox';
		box.value = value;
		box.checked = chosen.has(value);
		style(box, 'check');
		row.append(box, el('span', text));
		list.append(row);
		boxes.push(box);
	}
	const count = el('span');
	count.dataset.multiselectCount = '';
	count.setAttribute('aria-live', 'polite');
	const update = () => { count.textContent = translated('{n} of {total} selected', {n: boxes.filter(box => box.checked).length, total: boxes.length}); };
	const tools = el('div');
	tools.dataset.multiselectTools = '';
	const visible = () => boxes.filter(box => !box.closest('[data-multiselect-item]').hidden);
	if (filter ?? entries.length > 8) {
		const search = style(el('input'), 'input');
		search.type = 'search';
		search.placeholder = translated('Filter…');
		search.setAttribute('aria-label', translated('Filter {label}', {label}));
		search.addEventListener('input', () => {
			const words = search.value.toLowerCase().trim();
			for (const box of boxes) box.closest('[data-multiselect-item]').hidden = words !== '' && !box.parentElement.textContent.toLowerCase().includes(words);
		});
		// Enter in the filter must not submit the surrounding form.
		search.addEventListener('keydown', event => { if (event.key === 'Enter') event.preventDefault(); });
		tools.append(search);
	}
	const all = button(translated('Select all'), () => { for (const box of visible()) box.checked = true; update(); list.dispatchEvent(new Event('change', {bubbles: true})); });
	const none = button(translated('Clear'), () => { for (const box of visible()) box.checked = false; update(); list.dispatchEvent(new Event('change', {bubbles: true})); });
	all.setAttribute('aria-label', translated('Select all {label}', {label}));
	none.setAttribute('aria-label', translated('Clear {label}', {label}));
	tools.append(all, none, count);
	list.addEventListener('change', update);
	body.append(tools, list);
	if (help) body.append(hint(help));
	group.append(caption, body);
	update();
	return {
		group, boxes,
		read: () => boxes.filter(box => box.checked).map(box => box.value),
		set(next) { const wanted = new Set((next ?? []).map(String)); for (const box of boxes) box.checked = wanted.has(box.value); update(); },
	};
}

/**
 * A certificate, CA or CRL picker in one form row: a select grouped by kind, each entry named "Description (subject, until date)",
 * expired and revoked entries marked, an optional "None" entry, and a link to the manager page when the caller gives one.
 * items: [{refid, descr, subject?, kind?: 'ca'|'cert'|'crl', expires? (unix seconds), revoked?, group?}]. Returns {group, select, read}.
 */
export function certificatePicker(label, items, value = '', {none, manage, help, name} = {}) {
	const holder = el('div');
	const select = el('select');
	if (name) select.dataset.computed = name;
	if (none !== undefined) select.add(new Option(none, ''));
	const groups = new Map();
	const groupLabel = {ca: translated('Certificate authorities'), cert: translated('Certificates'), crl: translated('Revocation lists')};
	const now = Date.now() / 1000;
	for (const item of items ?? []) {
		const heading = item.group ?? groupLabel[item.kind] ?? '';
		let parent = select;
		if (heading) {
			if (!groups.has(heading)) { const optgroup = el('optgroup'); optgroup.label = heading; select.append(optgroup); groups.set(heading, optgroup); }
			parent = groups.get(heading);
		}
		const details = [item.subject, Number.isFinite(item.expires) ? translated('until {date}', {date: formatDate(item.expires,{dateStyle:'short'})}) : '']
			.filter(Boolean).join(', ');
		const marks = [Number.isFinite(item.expires) && item.expires < now ? translated('expired') : '', item.revoked ? translated('revoked') : ''].filter(Boolean);
		const text = item.descr + (details ? ' (' + details + ')' : '') + (marks.length ? ' - ' + marks.join(', ') : '');
		parent.append(new Option(text, item.refid));
	}
	if (value && ![...select.options].some(option => option.value === value)) select.add(new Option(value + ' (' + translated('unavailable') + ')', value));
	select.value = value ?? '';
	labeled(holder, label, select);
	const row = holder.firstElementChild;
	if (manage) {
		const link = el('a', translated('Manage certificates'));
		link.href = manage;
		link.dataset.page = '';
		link.dataset.certificateManage = '';
		row.append(link);
	}
	if (help) fieldHelp(row, help);
	return {group: row, select, read: () => select.value};
}

/**
 * A table whose rows may own child rows (IPsec phase 1 -> phase 2, IKE SA -> child SAs). A parent row starts with a disclosure
 * button (aria-expanded, aria-controls naming its children); children are indented rows under it, hidden while it is collapsed.
 * columns: [{title, cell: row => Node|string, className?}]; childColumns default to columns; children(row) returns the child rows.
 * `key(row)` names a parent so its open state survives a refresh through `update(rows)`. Returns {wrap, table, update(rows)}.
 */
export function nestedTable({label, columns, childColumns = columns, children, key = row => row.id, open = () => false, empty}) {
	const table = el('table');
	table.dataset.nestedTable = '';
	if (label) table.setAttribute('aria-label', label);
	const head = table.createTHead().insertRow();
	head.append(el('th'));
	head.firstChild.setAttribute('aria-hidden', 'true');
	head.firstChild.dataset.toggleColumn = '';
	for (const column of columns) { const th = el('th', column.title); th.scope = 'col'; head.append(th); }
	const body = table.createTBody();
	const opened = new Map();
	const fill = (tr, row, list) => {
		for (const column of list) {
			const td = tr.insertCell();
			const value = column.cell(row);
			if (value instanceof Node) td.append(value); else td.textContent = value ?? '';
			if (column.className) td.className = column.className;
		}
	};
	function update(rows) {
		body.replaceChildren();
		if (!rows.length && empty) { const tr = body.insertRow(); const td = tr.insertCell(); td.colSpan = columns.length + 1; td.append(empty); return; }
		for (const row of rows) {
			const id = String(key(row));
			const kids = children(row) ?? [];
			const tr = body.insertRow();
			tr.dataset.parentRow = id;
			const toggleCell = tr.insertCell();
			toggleCell.dataset.toggleColumn = '';
			const childIds = kids.map((_, index) => 'nested-' + table.id + '-' + id.replaceAll(/[^\w-]/g, '_') + '-' + index);
			if (kids.length) {
				const shown = opened.has(id) ? opened.get(id) : open(row);
				const toggle = style(el('button'), 'iconButton');
				toggle.type = 'button';
				toggle.dataset.nestedToggle = '';
				toggle.setAttribute('aria-expanded', String(shown));
				toggle.setAttribute('aria-controls', childIds.join(' '));
				const name = () => translated(toggle.getAttribute('aria-expanded') === 'true' ? 'Hide {count} entries' : 'Show {count} entries', {count: kids.length});
				toggle.append(icon('chevron-right'));
				toggle.setAttribute('aria-label', name());
				toggle.addEventListener('click', () => {
					const next = toggle.getAttribute('aria-expanded') !== 'true';
					opened.set(id, next);
					toggle.setAttribute('aria-expanded', String(next));
					toggle.setAttribute('aria-label', name());
					for (const childId of childIds) document.getElementById(childId).hidden = !next;
				});
				toggleCell.append(toggle);
				tr.dataset.expanded = String(shown);
			}
			fill(tr, row, columns);
			kids.forEach((child, index) => {
				const childRow = body.insertRow();
				childRow.id = childIds[index];
				childRow.dataset.childOf = id;
				childRow.hidden = !(opened.has(id) ? opened.get(id) : open(row));
				childRow.insertCell().dataset.toggleColumn = '';
				fill(childRow, child, childColumns);
				for (let extra = childColumns.length; extra < columns.length; extra++) childRow.insertCell();
			});
		}
	}
	table.id = 'nested-table-' + (++serial);
	return {wrap: tableWrap(table), table, update};
}

/**
 * A table refreshed from an HTTP snapshot (Status > OpenVPN, Status > IPsec) until a WebSocket subscription exists for it.
 * load(signal) resolves to the rows; columns: [{title, cell: row => Node|string, numeric?}]; key(row) keeps a row's identity, so a
 * refresh updates cells in place and the focus or an open row action is not lost. Polls every `interval` seconds while the tab is
 * visible, pauses while it is hidden, backs off after errors (up to four times the interval) and stops with `signal`. The strip above
 * the table shows the time of the last update and a Pause/Resume button. Returns {element, table, refresh(), pause(), resume()}.
 */
export function liveTable({label, columns, load, key, interval = 10, signal, empty, render}) {
	const element = el('section');
	element.dataset.liveTable = '';
	const strip = toolbar();
	const status = el('span');
	status.setAttribute('role', 'status');
	status.dataset.liveStatus = '';
	const table = el('table');
	if (label) table.setAttribute('aria-label', label);
	const head = table.createTHead().insertRow();
	for (const column of columns) { const th = el('th', column.title); th.scope = 'col'; if (column.numeric) th.dataset.numeric = ''; head.append(th); }
	const body = table.createTBody();
	const emptyRow = () => { const tr = el('tr'); const td = el('td'); td.colSpan = columns.length; td.append(empty ?? translated('Nothing to show.')); tr.append(td); return tr; };
	let paused = false, timer = 0, failures = 0, running = null;
	const toggle = button(translated('Pause'), () => (paused ? resume() : pause()));
	toggle.dataset.liveToggle = '';
	toggle.setAttribute('aria-pressed', 'false');
	strip.append(status, toolbarFill(), toggle);
	const cellValue = (column, row) => { const value = column.cell(row); return value instanceof Node ? value : document.createTextNode(String(value ?? '')); };
	function paint(rows) {
		const existing = new Map([...body.rows].filter(tr => tr.dataset.key !== undefined).map(tr => [tr.dataset.key, tr]));
		const next = [];
		for (const row of rows) {
			const id = String(key(row));
			let tr = existing.get(id);
			if (!tr) { tr = el('tr'); tr.dataset.key = id; for (const column of columns) { const td = el('td'); if (column.numeric) td.dataset.numeric = ''; tr.append(td); } }
			columns.forEach((column, index) => {
				const td = tr.cells[index];
				const fresh = cellValue(column, row);
				const before = td.textContent;
				// Replace only what changed, so a focused button in an unchanged cell keeps the focus.
				// Compared by what the page made, not by what the watcher later added (an action's icon), so a refresh keeps the focus.
				const signature = fresh.nodeType === Node.TEXT_NODE ? 't:' + fresh.textContent : 'h:' + fresh.outerHTML;
				if (td.dataset.liveSignature !== signature) {
					td.dataset.liveSignature = signature;
					td.replaceChildren(fresh);
					if (existing.has(id) && before !== td.textContent) { td.dataset.changed = ''; setTimeout(() => delete td.dataset.changed, 1200); }
				}
			});
			next.push(tr);
		}
		// Re-inserting the same rows would detach them and drop the focus; only touch the body when rows or order changed.
		const same = next.length > 0 && next.length === body.rows.length && next.every((tr, index) => body.rows[index] === tr);
		if (!same) body.replaceChildren(...(next.length ? next : [emptyRow()]));
		render?.(rows, table);
	}
	function schedule() {
		clearTimeout(timer);
		if (paused || signal?.aborted) return;
		timer = setTimeout(refresh, interval * 1000 * Math.min(4, 2 ** failures));
	}
	async function refresh() {
		clearTimeout(timer);
		if (signal?.aborted) return;
		if (document.hidden) { schedule(); return; }
		running?.abort();
		const request = new AbortController();
		running = request;
		try {
			const rows = await load(signal ? AbortSignal.any([signal, request.signal]) : request.signal);
			if (request.signal.aborted || signal?.aborted) return;
			failures = 0;
			paint(Array.isArray(rows) ? rows : []);
			status.textContent = translated('Updated {time}', {time: formatTime()});
			delete status.dataset.error;
		} catch (error) {
			if (request.signal.aborted || signal?.aborted) return;
			failures++;
			status.textContent = translated('The status could not be read: {reason}', {reason: error?.message ?? ''});
			status.dataset.error = '';
		} finally {
			if (running === request) running = null;
			schedule();
		}
	}
	function pause() {
		paused = true; clearTimeout(timer);
		toggle.textContent = translated('Resume'); toggle.setAttribute('aria-pressed', 'true');
	}
	function resume() {
		paused = false;
		toggle.textContent = translated('Pause'); toggle.setAttribute('aria-pressed', 'false');
		void refresh();
	}
	const visibility = () => { if (!document.hidden && !paused) void refresh(); };
	document.addEventListener('visibilitychange', visibility);
	signal?.addEventListener('abort', () => { clearTimeout(timer); running?.abort(); document.removeEventListener('visibilitychange', visibility); }, {once: true});
	body.append(emptyRow());
	element.append(strip, tableWrap(table));
	void refresh();
	return {element, table, refresh, pause, resume};
}

/**
 * A long form split into tabs (the IPsec phase 1 editor, PPPs): `tabs` is a list of {key, title, icon?, panels: [elements]}; the
 * panels move into one tab panel each. The strip is a role="tablist" with roving focus (arrows, Home, End). When validation marks a
 * field invalid, its tab opens, the field gets the focus and every tab with an error shows a dot. With `hash: true` (a page, not a
 * modal) the open tab is kept in the URL fragment and read back on load. Returns {strip, panels: Map(key -> panel), show(key)}.
 */
export function tabbedPanels(form, {label, tabs: list, hash = false, selected}) {
	const strip = el('div');
	strip.setAttribute('role', 'tablist');
	strip.setAttribute('aria-label', label);
	strip.dataset.formTabs = '';
	const panels = new Map();
	const buttons = new Map();
	const prefix = 'form-tabs-' + (++serial);
	for (const item of list) {
		const tabButton = el('button');
		tabButton.type = 'button';
		tabButton.id = prefix + '-tab-' + item.key;
		tabButton.setAttribute('role', 'tab');
		tabButton.setAttribute('aria-controls', prefix + '-panel-' + item.key);
		tabButton.dataset.tabKey = item.key;
		tabButton.dataset.unstyled = '';
		tabButton.append(icon(item.icon ?? iconForTitle(item.title)), el('span', item.title));
		const dot = el('span');
		dot.dataset.tabError = '';
		dot.hidden = true;
		tabButton.append(dot);
		tabButton.addEventListener('click', () => show(item.key, true));
		strip.append(tabButton);
		buttons.set(item.key, tabButton);
		const pane = el('div');
		pane.id = prefix + '-panel-' + item.key;
		pane.setAttribute('role', 'tabpanel');
		pane.setAttribute('aria-labelledby', tabButton.id);
		pane.dataset.formTabPanel = item.key;
		pane.classList.add('fs-tabpanel');
		panels.set(item.key, pane);
	}
	// The strip takes the place of the first panel; the tab panels follow it in tab order and receive their panels.
	const firstPanel = list.flatMap(item => item.panels)[0];
	if (firstPanel?.parentElement) firstPanel.parentElement.insertBefore(strip, firstPanel);
	else form.prepend(strip);
	let anchor = strip;
	for (const item of list) {
		const pane = panels.get(item.key);
		pane.append(...item.panels);
		anchor.after(pane);
		anchor = pane;
	}
	strip.addEventListener('keydown', event => {
		const keys = [...buttons.keys()];
		const at = keys.indexOf(document.activeElement?.dataset.tabKey);
		const next = {ArrowRight: keys[(at + 1) % keys.length], ArrowLeft: keys[(at - 1 + keys.length) % keys.length], Home: keys[0], End: keys.at(-1)}[event.key];
		if (next === undefined || at < 0) return;
		event.preventDefault();
		show(next, true);
		buttons.get(next).focus();
	});
	function show(key, user = false) {
		if (!panels.has(key)) key = list[0]?.key;
		for (const [name, pane] of panels) {
			const active = name === key;
			pane.hidden = !active;
			buttons.get(name).setAttribute('aria-selected', String(active));
			buttons.get(name).tabIndex = active ? 0 : -1;
		}
		// Reveal the selected tab without moving the page or the enclosing dialog.
		if (buttons.has(key) && strip.scrollWidth > strip.clientWidth) {
			const tab = buttons.get(key).getBoundingClientRect();
			const bounds = strip.getBoundingClientRect();
			if (tab.left < bounds.left) strip.scrollLeft += tab.left - bounds.left;
			else if (tab.right > bounds.right) strip.scrollLeft += tab.right - bounds.right;
		}
		if (hash && user) history.replaceState(history.state, '', '#' + key);
	}
	const fromHash = hash ? decodeURIComponent(location.hash.slice(1)) : '';
	show(panels.has(fromHash) ? fromHash : selected ?? list[0]?.key);
	// An invalid field opens its tab (the shared client sets aria-invalid; native constraint checks fire "invalid").
	const reveal = field => {
		const pane = field.closest('[data-form-tab-panel]');
		if (!pane || !panels.has(pane.dataset.formTabPanel)) return;
		if (pane.hidden) { show(pane.dataset.formTabPanel); field.focus?.(); }
	};
	const marks = () => {
		let firstInvalid = null;
		for (const [name, pane] of panels) {
			const bad = pane.querySelector('[aria-invalid="true"], [data-error-for]:not(:empty)');
			buttons.get(name).querySelector('[data-tab-error]').hidden = !bad;
			firstInvalid ??= bad && pane.querySelector('[aria-invalid="true"]');
		}
		return firstInvalid;
	};
	form.addEventListener('invalid', event => reveal(event.target), true);
	new MutationObserver(records => {
		const invalid = marks();
		if (invalid && records.some(record => record.attributeName === 'aria-invalid' && record.target.getAttribute('aria-invalid') === 'true')) {
			const visibleError = [...panels.values()].some(pane => !pane.hidden && pane.querySelector('[aria-invalid="true"]'));
			if (!visibleError) reveal(invalid);
		}
	}).observe(form, {subtree: true, attributes: true, attributeFilter: ['aria-invalid'], childList: true, characterData: true});
	return {strip, panels, show};
}

/**
 * Rows that only apply for some values of other fields (IPsec authentication method, OpenVPN mode). `names` are the fields whose rows
 * show while predicate(values) is true; values maps each named control of the form (by name or data-computed) to its value
 * (checkboxes give true/false). Hidden rows keep their values; the caller decides what to submit. Returns the refresh function.
 */
export function showWhen(form, names, predicate) {
	const valueOf = control => control.type === 'checkbox' ? control.checked : control.value;
	const values = () => {
		const result = {};
		for (const control of form.querySelectorAll('[name], [data-computed]')) {
			const key = control.getAttribute('name') ?? control.dataset.computed;
			if (key && !(key in result) && 'value' in control) result[key] = valueOf(control);
		}
		return result;
	};
	const rows = () => names.map(key => form.querySelector('[name="' + CSS.escape(key) + '"], [data-computed="' + CSS.escape(key) + '"]'))
		.filter(Boolean).map(control => control.closest('[data-field], [data-repeat]') ?? control);
	const refresh = () => {
		const shown = Boolean(predicate(values()));
		for (const row of rows()) {
			row.hidden = !shown;
			const output = row.nextElementSibling;
			if (output?.matches('[data-error-for]')) output.hidden = !shown;
		}
	};
	form.addEventListener('change', refresh);
	form.addEventListener('input', refresh);
	refresh();
	return refresh;
}

// Static markup carries semantics only; this gives it the same roles the builders give generated markup.
export function enhance(root) {
	for (const node of root.querySelectorAll('input, select, textarea')) control(node);
	for (const node of root.querySelectorAll('button')) {
		if (node.closest('[data-unstyled]') || node.matches('.fs-icon-btn, .fs-select-trigger, .btn, .btn-solid, .btn-outline')) continue;
		const secondary = node.classList.contains('secondary') || node.classList.contains('danger');
		node.classList.remove('secondary', 'danger');
		style(node, secondary ? 'button.secondary' : 'button');
	}
	for (const node of root.querySelectorAll('label')) style(node, 'label');
	for (const node of root.querySelectorAll('p.error')) style(node, 'error');
}

// ---- Guides (step by step) ----------------------------------------------------------------------------------------------------
// The step indicator of a guide: one icon per step, a tick once a step is done. Finished steps are buttons that lead back; the
// line under the list names the current step where the labels do not fit (narrow screens).
export function stepper(steps, current, {label = translated('Steps'), go} = {}) {
	const navigation = el('nav');
	navigation.dataset.guideSteps = '';
	navigation.setAttribute('aria-label', label);
	const list = el('ol');
	list.style.setProperty('--guide-steps', String(steps.length));
	steps.forEach((step, index) => {
		const item = el('li');
		item.dataset.state = index === current ? 'current' : index < current ? 'done' : 'next';
		if (index === current) item.setAttribute('aria-current', 'step');
		const done = index < current;
		const box = done && go ? el('button') : el('span');
		if (box instanceof HTMLButtonElement) { box.type = 'button'; box.dataset.unstyled = ''; box.addEventListener('click', () => go(index)); }
		box.dataset.guideStep = '';
		box.title = step.label;
		const mark = el('span');
		mark.dataset.guideMark = '';
		mark.append(glyph(done ? 'check' : step.icon));
		const name = el('span', step.label);
		name.dataset.guideName = '';
		box.append(mark, name);
		item.append(box);
		list.append(item);
	});
	const count = el('p', translated('Step {number} of {count}: {name}', {number: current + 1, count: steps.length, name: steps[current].label}));
	count.dataset.guideCount = '';
	navigation.append(list, count);
	return navigation;
}

// One choice of a few, as large cards with an icon: real radio buttons, so arrows, forms and field errors work as usual.
export function choiceCards({name, legend, options, value, onChange}) {
	const group = el('fieldset');
	group.dataset.choiceCards = '';
	const title = el('legend', legend);
	title.className = 'visually-hidden';
	group.append(title);
	for (const option of options) {
		const card = el('label');
		card.dataset.choiceCard = '';
		const input = el('input');
		input.type = 'radio';
		input.name = name + '-choice';
		input.value = option.value;
		input.checked = option.value === value;
		input.disabled = Boolean(option.disabled);
		// No form owner: the choice is reported through onChange and never travels as a form field of its own.
		input.setAttribute('form', '');
		style(input, 'radio');
		input.addEventListener('change', () => { if (input.checked) onChange(option.value); });
		const mark = el('span');
		mark.dataset.choiceIcon = '';
		mark.append(glyph(option.icon));
		const words = el('span');
		words.dataset.choiceText = '';
		words.append(el('b', option.label), el('small', option.description));
		card.append(input, mark, words);
		group.append(card);
	}
	return group;
}

// A password input with a show/hide button beside it. Returns the group; the input keeps its id and name.
export function revealable(input) {
	input.type = 'password';
	const group = inputGroup(input);
	const toggle = el('button');
	toggle.type = 'button';
	toggle.className = 'btn-outline theme-secondary';
	const show = () => {
		const hidden = input.type === 'password';
		toggle.replaceChildren(glyph(hidden ? 'view' : 'hide'));
		toggle.setAttribute('aria-label', translated(hidden ? 'Show password' : 'Hide password'));
		toggle.setAttribute('aria-pressed', String(!hidden));
	};
	toggle.addEventListener('click', () => { input.type = input.type === 'password' ? 'text' : 'password'; show(); });
	show();
	group.append(toggle);
	return group;
}
