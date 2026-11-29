/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// The list shared by the Firewall > NAT pages: search and filter chips kept in the URL, paging, selection with bulk actions and
// separator rows; plus the small editor helpers their dialogs need.
import {registerForm} from '../shared/commands.js';
import {message as t} from '../shared/language.js';
import {asIconButton, badge, countLabel, el, emptyState, errorOutput, pager, tableWrap, toolbar, toolbarFill} from '../shared/ui.js';

export const PAGE_SIZE = 50;
export const PROTOCOL_LABELS = {any: 'Any', tcp: 'TCP', udp: 'UDP', 'tcp/udp': 'TCP/UDP', sctp: 'SCTP', icmp: 'ICMP', esp: 'ESP', ah: 'AH',
	gre: 'GRE', ipencap: 'IPIP', ipv6: 'IPV6', igmp: 'IGMP', pim: 'PIM', ospf: 'OSPF', carp: 'CARP', pfsync: 'PFSYNC'};
export const PORT_PROTOCOLS = ['tcp', 'udp', 'tcp/udp', 'sctp'];
// The well known ports of the 1.2 port pickers.
const PORTS = [[21, 'FTP'], [22, 'SSH'], [23, 'Telnet'], [25, 'SMTP'], [53, 'DNS'], [80, 'HTTP'], [110, 'POP3'], [123, 'NTP'], [143, 'IMAP'],
	[443, 'HTTPS'], [465, 'SMTP/S'], [587, 'SUBMISSION'], [993, 'IMAP/S'], [995, 'POP3/S'], [1194, 'OpenVPN'], [3389, 'MS RDP'], [5060, 'SIP'], [8080, 'HTTP-ALT']];

export function range(first, last) {
	return last == null || first === last ? String(first) : first + '–' + last;
}

/** A cell of one main line and quieter detail lines. */
export function stacked(main, ...details) {
	const box = el('div');
	box.append(el('div', main));
	for (const detail of details.filter(Boolean)) {
		const line = el('div', detail);
		line.className = 'small fg-secondary';
		box.append(line);
	}
	return box;
}

export function familyLabel(family) {
	return family === 'inet6' ? 'IPv6' : family === 'inet46' ? 'IPv4+IPv6' : 'IPv4';
}

export function statusBadge(row) {
	return row.enabled ? badge(t('Enabled'), 'pass') : badge(t('Disabled'), 'neutral');
}

/** The filters every NAT list offers; `family` and `interface` read the row fields (absent means IPv4 and WAN). */
export function commonFilters(rows, families = true) {
	const interfaces = [...new Set(rows.map(row => row.interface ?? 'wan'))].sort();
	return [
		{key: 'interface', label: t('Interface'), options: interfaces.map(role => [role, role.toUpperCase()]),
			match: (row, value) => (row.interface ?? 'wan') === value},
		...(families ? [{key: 'family', label: t('Address family'), options: [['inet', 'IPv4'], ['inet6', 'IPv6']],
			match: (row, value) => (row.family ?? 'inet') === value || row.family === 'inet46'}] : []),
		{key: 'state', label: t('Status'), options: [['enabled', t('Enabled')], ['disabled', t('Disabled')]],
			match: (row, value) => row.enabled === (value === 'enabled')},
	];
}

/** A command of the list's toolbar or of a separator row that submits `values()` through the shared form client. */
function command({label, descriptor, name, values, api, signal, done, confirmation = () => '', icon, danger = false}) {
	const form = el('form');
	const submit = el('button', label);
	submit.type = 'submit';
	if (icon) asIconButton(submit, icon, danger ? 'danger' : 'secondary');
	else submit.className = 'btn-outline theme-' + (danger ? 'danger' : 'secondary') + ' btn-sm';
	form.append(submit);
	const error = errorOutput();
	form.append(error);
	for (const field of Object.keys(descriptor.fields).filter(field => field !== 'revision')) {
		const output = errorOutput(field);
		output.classList.add('visually-hidden');
		form.append(output);
	}
	const fields = Object.keys(values());
	registerForm(form, {descriptor, signal, computed: Object.fromEntries(fields.map(key => [key, () => values()[key]])),
		confirmation: () => confirmation(), async execute(body) {
			const receipt = await api.request(descriptor.path, {method: descriptor.method, command: name, body, signal});
			if (!signal.aborted) await done(receipt);
		}});
	return {form, submit};
}

/**
 * `columns`: header texts after the selection box. `cells(row, index)`: one node or string per column. `bulk`: {operation, descriptor,
 * revision}. `separators`: {rows, actions(separator, position)} shown between the rows while no filter is active.
 */
export function natList(content, {rows, columns, cells, text, name, filters, bulk, separators, empty, api, signal, saved}) {
	const query = new URLSearchParams(location.search);
	const selected = new Set();
	const search = el('input');
	search.type = 'search';
	search.className = 'form-control';
	search.value = query.get('q') ?? '';
	search.placeholder = t('Search');
	search.setAttribute('aria-label', t('Search'));
	const selects = filters.map(filter => {
		const select = el('select');
		select.className = 'form-control';
		select.setAttribute('aria-label', filter.label);
		select.add(new Option(filter.label + ': ' + t('All'), ''));
		for (const [value, label] of filter.options) select.add(new Option(label, value));
		select.value = filter.options.some(([value]) => value === query.get(filter.key)) ? query.get(filter.key) : '';
		return {filter, select};
	});
	const count = countLabel(t('entry'), t('entries'));
	const bar = toolbar(search, ...selects.map(item => item.select), count, toolbarFill());
	bar.classList.add('my-3');
	const bulkButtons = [];
	if (bulk?.descriptor) {
		for (const [operation, label, danger] of [['toggle', t('Toggle selected'), false], ['remove', t('Delete selected'), true]]) {
			const item = command({label, danger, name: bulk.operation, descriptor: bulk.descriptor, api, signal,
				values: () => ({revision: bulk.revision, ids: [...selected], operation}),
				confirmation: () => operation === 'remove' ? t('Delete the selected rules?') : '', done: receipt => saved(t('Changes saved.'), receipt.id)});
			item.submit.disabled = true;
			bulkButtons.push(item.submit);
			bar.append(item.form);
		}
	}
	const results = el('div');
	content.append(bar, results);
	let page = Number(query.get('page')) || 1;
	const sync = () => { for (const button of bulkButtons) button.disabled = selected.size === 0; };

	function remember() {
		const next = new URLSearchParams(location.search);
		for (const [key, value] of [['q', search.value], ...selects.map(item => [item.filter.key, item.select.value]), ['page', page > 1 ? String(page) : '']]) {
			if (value) next.set(key, value);
			else next.delete(key);
		}
		history.replaceState(history.state, '', location.pathname + (next.size ? '?' + next : ''));
	}

	function display() {
		const term = search.value.trim().toLowerCase();
		const filtered = Boolean(term) || selects.some(item => item.select.value);
		const shown = rows.map((row, index) => ({row, index})).filter(({row}) => (!term || text(row).toLowerCase().includes(term))
			&& selects.every(({filter, select}) => !select.value || filter.match(row, select.value)));
		const last = Math.max(1, Math.ceil(shown.length / PAGE_SIZE));
		page = Math.min(Math.max(1, page), last);
		count.update(shown.length);
		selected.clear();
		sync();
		const marks = filtered ? [] : separators?.rows ?? [];
		if (!shown.length && !marks.length) {
			results.replaceChildren(emptyState(rows.length ? t('Nothing matches the filter.') : empty));
			return;
		}
		const table = el('table');
		const head = table.createTHead().insertRow();
		const all = el('input');
		all.type = 'checkbox';
		all.setAttribute('aria-label', t('Select all'));
		const boxes = [];
		const headings = bulk?.descriptor ? [all, ...columns] : columns;
		for (const column of headings) {
			const th = el('th');
			th.scope = 'col';
			th.append(column);
			head.append(th);
		}
		const body = table.createTBody();
		const separator = mark => {
			const line = body.insertRow();
			line.dataset.separator = mark.id;
			const cell = line.insertCell();
			cell.colSpan = headings.length;
			cell.className = 'bg-subtle-' + mark.color;
			const box = el('div');
			box.className = 'd-flex align-items-center gap-3';
			const title = el('strong', mark.text);
			title.className = 'me-auto';
			box.append(title, ...separators.actions(mark));
			cell.append(box);
		};
		const start = (page - 1) * PAGE_SIZE;
		for (const {row, index} of shown.slice(start, start + PAGE_SIZE)) {
			for (const mark of marks.filter(mark => mark.position === index)) separator(mark);
			const line = body.insertRow();
			if (!row.enabled) line.className = 'fg-secondary';
			if (bulk?.descriptor) {
				const box = el('input');
				box.type = 'checkbox';
				box.setAttribute('aria-label', t('Select {name}', {name: name(row)}));
				box.addEventListener('change', () => {
					if (box.checked) selected.add(row.id);
					else selected.delete(row.id);
					sync();
				});
				boxes.push([box, row.id]);
				line.insertCell().append(box);
			}
			for (const value of cells(row, index)) line.insertCell().append(value);
		}
		for (const mark of marks.filter(mark => page === last && mark.position >= rows.length)) separator(mark);
		all.addEventListener('change', () => {
			selected.clear();
			for (const [box, id] of boxes) {
				box.checked = all.checked;
				if (all.checked) selected.add(id);
			}
			sync();
		});
		results.replaceChildren(tableWrap(table), pager(page, last, next => { page = next; remember(); display(); }));
	}
	for (const control of [search, ...selects.map(item => item.select)]) {
		control.addEventListener(control === search ? 'input' : 'change', () => { page = 1; remember(); display(); });
	}
	display();
}

export {command as listCommand};

/** A field the list sets itself (where a new entry goes) is submitted without being shown. */
export function hideField(form, name) {
	const row = form?.querySelector('[name="' + name + '"], [data-computed="' + name + '"]')?.closest('[data-field]');
	if (row) row.hidden = true;
}

/** Datalist suggestions for text and number fields of an editor. */
export function suggest(form, field, entries) {
	const input = form.querySelector('input[name="' + field + '"], input[data-computed="' + field + '"]');
	if (!input || !entries.length) return;
	const list = el('datalist');
	list.id = 'nat-' + field.replaceAll('_', '-');
	for (const [value, label] of entries) list.append(new Option(label ?? value, value));
	input.setAttribute('list', list.id);
	form.append(list);
}

export function suggestPorts(form, fields) {
	for (const field of fields) suggest(form, field, PORTS.map(([port, label]) => [String(port), label + ' (' + port + ')']));
}

/** Address suggestions: aliases and the interface selectors. `kinds` of selector: self, network, address. */
export function addressSuggestions(aliases, roles, kinds) {
	return [...(aliases ?? []).map(name => ['@' + name]), ...(kinds.includes('any') ? [['any', t('Any')]] : []),
		...(kinds.includes('self') ? [['self', t('This Firewall (self)')]] : []),
		...roles.flatMap(role => [...(kinds.includes('network') ? [['network:' + role, role.toUpperCase() + ' ' + t('subnets')]] : []),
			...(kinds.includes('address') ? [['address:' + role, role.toUpperCase() + ' ' + t('address')]] : [])])];
}

export function value(form, name) {
	const control = form.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');
	return control?.type === 'checkbox' ? control.checked : control?.value;
}

/**
 * Show the rows of `names` only while predicate() is true. An optional field with its "Include" box is hidden with the box and
 * left out of the submitted values while hidden.
 */
export function showFields(form, names, predicate) {
	const parts = () => names.map(name => {
		const control = form.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');
		if (!control) return null;
		const row = control.closest('[data-field]') ?? control;
		// settingsForm wraps an optional field in its own fieldset after its "Include" row; panels are fieldsets too.
		const optional = control.closest('fieldset:not([data-form-panel]):not([data-settings-section])');
		const include = optional?.previousElementSibling;
		const toggle = include?.matches('[data-field]') ? include.querySelector('input[type="checkbox"]') : null;
		return {row, optional: toggle ? optional : null, toggle};
	}).filter(Boolean);
	let hidden;
	const refresh = () => {
		const hide = !predicate();
		if (hide === hidden) return;
		hidden = hide;
		for (const {row, optional, toggle} of parts()) {
			row.hidden = hide;
			const output = row.nextElementSibling;
			if (output?.matches('[data-error-for]')) output.hidden = hide;
			if (!toggle) continue;
			optional.hidden = hide;
			toggle.closest('[data-field]').hidden = hide;
			if (hide && toggle.checked) {
				toggle.checked = false;
				toggle.dispatchEvent(new Event('change', {bubbles: true}));
			}
		}
	};
	form.addEventListener('change', refresh);
	refresh();
}
