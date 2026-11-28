/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Shared pieces of System > Certificates (Authorities, Certificates, Revocation, Renew): the descriptor-driven modal editor, the
// searchable paged list, downloads and the confirmation dialog. Every field is validated by shared/commands.js against the
// descriptor the server registered; the pages only decide which fields a choice shows.
import {accordion, actions, badge, button, countLabel, el, emptyState, errorOutput, fieldHelp, helpNote, iconButton, labeled, modal, pager, panel,
	repeatRow, repeater, toolbar, toolbarFill} from '../shared/ui.js';
import {registerForm} from '../shared/commands.js';
import {icon} from '../shared/icons.js';
import {message} from '../shared/language.js';
import {notify} from '../shared/notify.js';
import {table} from '../shared/page-parts.js';

const PAGE_SIZE = 25;
let sequence = 0;

export const day = seconds => seconds === null || seconds === undefined ? '' : new Date(seconds * 1000).toISOString().slice(0, 10);

function styled(signal) {
	if (document.querySelector('link[data-certificates]')) return Promise.resolve();
	return new Promise(resolve => {
		const link = el('link');
		link.rel = 'stylesheet';
		link.href = '/assets/system/certificates.css';
		link.dataset.certificates = '';
		link.addEventListener('load', resolve, {once: true});
		link.addEventListener('error', resolve, {once: true});
		signal.addEventListener('abort', resolve, {once: true});
		document.head.append(link);
	});
}

/** Load a page's rows and the command registry together. */
export async function load(ctx, endpoint) {
	const [data, forms] = (await Promise.all([ctx.api.request(endpoint, {signal: ctx.signal}), ctx.api.request('/api/v1/forms', {signal: ctx.signal}), styled(ctx.signal)]));
	return {data, ops: forms.operations ?? {}};
}

/** Send a registered command from a button (no form fields): report a refusal as a toast. Resolves to the receipt or null. */
export async function send(ctx, descriptor, command, body) {
	try {
		return await ctx.api.request(descriptor.path, {method: descriptor.method, command, body, signal: ctx.signal});
	} catch (error) {
		notify(error?.message ?? 'The request failed.', {kind: 'error'});
		return null;
	}
}

/** Offer text or base64 content as a file download. */
export function download(file) {
	const bytes = file.encoding === 'base64' ? Uint8Array.from(atob(file.content), character => character.charCodeAt(0)) : new TextEncoder().encode(file.content);
	const link = el('a');
	link.href = URL.createObjectURL(new Blob([bytes], {type: 'application/octet-stream'}));
	link.download = file.filename;
	document.body.append(link);
	link.click();
	link.remove();
	setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

/** The list state lives in the URL fragment: search text, filter chip and page survive reloads and history. */
function readState() {
	const params = new URLSearchParams(location.hash.slice(1));
	const page = Number.parseInt(params.get('page') ?? '1', 10);
	return {q: params.get('q') ?? '', filter: params.get('filter') ?? '', page: Number.isSafeInteger(page) && page > 0 ? page : 1};
}

function keepState(state) {
	const params = new URLSearchParams();
	if (state.q) params.set('q', state.q);
	if (state.filter) params.set('filter', state.filter);
	if (state.page > 1) params.set('page', String(state.page));
	const hash = params.toString();
	history.replaceState(history.state, '', location.pathname + location.search + (hash ? '#' + hash : ''));
}

/**
 * A searchable list: toolbar (search, filter chips with counts, count, the add button), sortable table, pager, empty states.
 * columns: [{title, cell(row) -> string|Node}]; filters: [{id, label, test(row)}]; text(row) is what the search matches.
 */
export function listView(target, {rows, columns, text, filters = [], actionsFor, add, noun, nouns = noun + 's', empty}) {
	const state = readState();
	const bar = toolbar();
	const search = el('input');
	search.type = 'search';
	search.placeholder = message('Search');
	search.setAttribute('aria-label', message('Search') + ' ' + nouns);
	search.value = state.q;
	const count = countLabel(noun, nouns);
	const chips = el('div');
	chips.setAttribute('role', 'group');
	chips.setAttribute('aria-label', message('Filter'));
	chips.dataset.chips = '';
	bar.append(search, chips, toolbarFill(), count);
	if (add) bar.append(add);
	const results = el('div');
	target.append(bar, results);
	const chipButtons = new Map();
	for (const filter of [{id: '', label: 'All', test: () => true}, ...filters]) {
		const chip = el('button');
		chip.type = 'button';
		chip.dataset.chip = filter.id;
		chip.addEventListener('click', () => { state.filter = filter.id; state.page = 1; display(); });
		chips.append(chip);
		chipButtons.set(filter.id, [chip, filter]);
	}
	chips.hidden = filters.length === 0;
	function display() {
		const term = search.value.toLowerCase().trim();
		state.q = search.value.trim();
		const matching = rows.filter(row => !term || text(row).toLowerCase().includes(term));
		for (const [id, [chip, filter]] of chipButtons) {
			chip.textContent = message(filter.label) + ' (' + matching.filter(filter.test).length + ')';
			chip.setAttribute('aria-pressed', String(id === state.filter));
		}
		const shown = matching.filter((chipButtons.get(state.filter) ?? chipButtons.get(''))[1].test);
		const last = Math.max(1, Math.ceil(shown.length / PAGE_SIZE));
		state.page = Math.min(state.page, last);
		count.update(shown.length);
		keepState(state);
		if (rows.length === 0) { results.replaceChildren(empty ?? emptyState(message('Nothing here yet.'))); return; }
		if (shown.length === 0) {
			const clear = button(message('Clear filters'), () => { search.value = ''; state.filter = ''; state.page = 1; display(); });
			results.replaceChildren(emptyState(message('No match'), undefined, clear));
			return;
		}
		const page = shown.slice((state.page - 1) * PAGE_SIZE, state.page * PAGE_SIZE);
		results.replaceChildren(table([...columns.map(column => message(column.title)), message('Actions')],
			page.map(row => [...columns.map(column => column.cell(row)), actionsFor(row)]), {sortable: columns.map((column, index) => index)}),
		pager(state.page, last, next => { state.page = next; display(); }));
	}
	search.addEventListener('input', () => { state.page = 1; display(); });
	display();
}

/** Row action icon button: always an accessible name; `danger` for destructive ones. */
export function action(name, label, activate, kind = 'secondary') {
	return iconButton(name, label, activate, kind);
}

export function stateBadge(text, tone = 'neutral') {
	return badge(message(text), tone);
}

/** The cell that shows what uses an object: a count badge with the full list as its title. */
export function usageCell(uses) {
	const cell = el('span');
	if (uses.length === 0) { cell.textContent = message('Not in use'); return cell; }
	const used = badge(message('In use') + ' (' + uses.length + ')', 'info');
	used.title = uses.join('\n');
	cell.append(used);
	return cell;
}

/** A modal that holds one form: heading, panels, a single right-aligned button row (Cancel, then the primary action). */
export function formDialog(ctx, {title, descriptor, submit, execute, accordionKey, opener, confirmation}) {
	const shell = modal({host: ctx.target, opener, signal: ctx.signal});
	const dialog = shell.dialog;
	dialog.dataset.certificateDialog = '';
	const heading = el('h2', title);
	heading.id = 'cert-dialog-title-' + (++sequence);
	shell.labelBy(heading);
	const form = el('form');
	form.noValidate = true;
	const body = el('div');
	body.dataset.dialogBody = '';
	const row = actions();
	row.dataset.dialogActions = '';
	const cancel = button(message('Cancel'), () => shell.close());
	const primary = el('button', message(submit));
	primary.type = 'submit';
	row.append(cancel, primary);
	form.append(body, errorOutput(), row);
	dialog.append(heading, form);
	ctx.target.append(dialog);
	const fields = new Map();
	const panels = [];
	const refresh = () => {
		for (const item of panels) item.box.hidden = !item.show();
		for (const field of fields.values()) field.row.hidden = !field.shown();
	};
	form.addEventListener('input', refresh);
	form.addEventListener('change', refresh);
	const api = {
		dialog, modal: shell, form, body, fields, refresh,
		/** A panel of rows; `show()` decides whether the current choice offers it. */
		panel(name, {show = () => true} = {}) {
			const box = panel(message(name), true);
			box.dataset.settingsSection = '';
			const item = {box, show};
			panels.push(item);
			return {box, item, field: (key, spec) => api.field(box, key, {...spec, panelShown: show})};
		},
		/** One labelled row. kind: text, password, number, textarea, select, check, file. */
		field(container, key, {kind = 'text', label, choices = [], value = '', help, show = () => true, panelShown = () => true, readonly = false}) {
			const spec = descriptor.fields[key];
			const text = message(label ?? spec?.label ?? key);
			let input;
			if (kind === 'select') {
				input = el('select');
				for (const choice of choices) input.add(new Option(message(Array.isArray(choice) ? choice[1] : choice), Array.isArray(choice) ? choice[0] : choice));
				input.value = String(value);
				if (input.selectedIndex < 0 && input.options.length) input.selectedIndex = 0;
			} else if (kind === 'textarea') {
				input = el('textarea');
				input.rows = 5;
				input.spellcheck = false;
				input.autocomplete = 'off';
				input.value = value;
			} else {
				input = el('input');
				input.type = kind === 'check' ? 'checkbox' : kind === 'password' ? 'password' : kind === 'number' ? 'number' : kind === 'file' ? 'file' : 'text';
				if (kind === 'check') input.checked = value === true;
				else if (kind !== 'file') input.value = value;
				input.autocomplete = kind === 'password' ? 'new-password' : 'off';
			}
			input.readOnly = readonly;
			input.dataset.computed = key;
			labeled(container, text, input);
			const rowNode = input.closest('[data-field]');
			if (help) fieldHelp(rowNode, message(help));
			rowNode.append(errorOutput(key));
			const field = {input, row: rowNode, kind, shown: () => panelShown() && show(), spec};
			if (kind === 'file') {
				field.bytes = null;
				input.addEventListener('change', async () => {
					const file = input.files[0];
					field.bytes = file ? btoa(String.fromCharCode(...new Uint8Array(await file.arrayBuffer()))) : null;
				});
			}
			fields.set(key, field);
			return field;
		},
		/** Rows of {type, value} alternative names. */
		names(container, key, types) {
			const list = repeater(message('Alternative Names'), {columns: [message('Type'), message('Value')], addLabel: message('Add name'), addName: message('Add alternative name'),
				activate: () => addRow()});
			const rows = [];
			function addRow(type = types[0], value = '') {
				const select = el('select');
				for (const item of types) select.add(new Option(item, item));
				select.value = type;
				select.setAttribute('aria-label', message('Type'));
				const input = el('input');
				input.type = 'text';
				input.value = value;
				input.setAttribute('aria-label', message('Value'));
				const remove = iconButton('delete', message('Remove alternative name'), () => { entry.remove(); rows.splice(rows.indexOf(entry), 1); }, 'danger');
				const entry = repeatRow([select, input], remove);
				entry.read = () => ({type: select.value, value: input.value.trim()});
				rows.push(entry);
				list.list.append(entry);
			}
			container.append(list.group, errorOutput(key));
			list.group.dataset.computed = key;
			fields.set(key, {input: list.group, row: list.group, kind: 'names', shown: () => true, read: () => rows.map(entry => entry.read()).filter(item => item.value !== '')});
			return list;
		},
		/** Show the panels as an accordion when there are more than three. */
		mount() {
			body.append(panels.length > 3 ? accordion(accordionKey ?? 'certificates', panels.map(item => item.box), {open: panels.map((item, index) => index), toolbar: false}) : (() => {
				const wrap = el('div');
				for (const item of panels) item.box.open = true;
				wrap.append(...panels.map(item => item.box));
				return wrap;
			})());
			refresh();
		},
	};
	const computed = {};
	const included = {};
	api.bind = () => {
		for (const [key, field] of fields) {
			included[key] = () => field.shown();
			computed[key] = () => {
				if (field.read) return field.read();
				if (field.kind === 'check') return field.input.checked;
				if (field.kind === 'file') return field.bytes ?? undefined;
				const raw = field.input.value;
				const type = field.spec?.type;
				if (type === 'integer') return raw === '' ? undefined : Number(raw);
				return raw === '' && !field.spec?.required ? undefined : raw;
			};
		}
		registerForm(form, {descriptor, computed: {...computed, ...(api.extra ?? {})}, included, signal: ctx.signal, confirmation,
			async execute(values) {
				await execute(values);
				shell.close();
			}});
	};
	api.open = () => { api.bind(); shell.open(form.querySelector('input:not([type=hidden]), select, textarea') ?? primary); };
	return api;
}

/** A confirmation: the title names the object, one sentence of consequence, the destructive button carries the verb. */
export function confirm(ctx, {title, body, verb, run, opener}) {
	const shell = modal({host: ctx.target, opener, signal: ctx.signal});
	const dialog = shell.dialog;
	dialog.dataset.certificateDialog = '';
	dialog.dataset.confirm = '';
	const heading = el('h2', title);
	heading.id = 'cert-confirm-title-' + (++sequence);
	shell.labelBy(heading);
	const output = errorOutput();
	const row = actions();
	row.dataset.dialogActions = '';
	const go = button(verb, async () => {
		go.disabled = true;
		try {
			await run();
			shell.close();
		} catch (error) {
			output.textContent = error?.message ?? message('The request failed.');
			go.disabled = false;
		}
	}, 'danger');
	row.append(button(message('Cancel'), () => shell.close()), go);
	dialog.append(heading, el('p', body), output, row);
	shell.open();
	return dialog;
}

/** The standard "Add" button of a list. */
export function addButton(label, activate) {
	const add = button(message(label), activate, '');
	add.prepend(icon('add'), document.createTextNode(' '));
	return add;
}

export const keyChoices = options => ({
	types: options.keyTypes.map(value => [value, value]), lengths: options.keyLengths.map(value => [value, value + ' bits']),
	curves: options.curves.map(value => [value, value]), digests: options.digests.map(value => [value, value.toUpperCase().replace('SHA', 'SHA-')])
});

/** The distinguished-name rows, with the common name first. */
export function subjectRows(container, field, prefix, show = () => true) {
	field(prefix + 'dn_commonname', {});
	field(prefix + 'dn_country', {help: 'Two letters, for example DE. Leave empty to omit it.'});
	for (const name of ['state', 'city', 'organization', 'organizationalunit']) field(prefix + 'dn_' + name, {});
}

/** Key type, length, curve and digest rows with their conditions. */
export function keyRows(field, prefix, options, defaults = {}) {
	const choices = keyChoices(options);
	const type = field(prefix + 'keytype', {kind: 'select', choices: choices.types, value: defaults.type ?? 'RSA'});
	const rsa = () => type.input.value === 'RSA';
	field(prefix + 'keylen', {kind: 'select', choices: choices.lengths, value: defaults.length ?? '2048', show: rsa});
	field(prefix + 'ecname', {kind: 'select', choices: choices.curves, value: 'prime256v1', show: () => !rsa()});
	field(prefix === '' ? 'digest_alg' : prefix + 'digest_alg', {kind: 'select', choices: choices.digests, value: 'sha256'});
}

export function pageNote(target, text) {
	const note = el('p', message(text));
	note.dataset.pageNote = '';
	target.append(note);
}
