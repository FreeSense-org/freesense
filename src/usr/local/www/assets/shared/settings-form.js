/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {registerForm, runRegisteredForm} from './commands.js';
import {message as translated} from './language.js';
import {buildField, fieldType} from './field-types.js';
import {icon} from './icons.js';
import {asIconButton, button, formCancel, modal, rowActions, toolbar, toolbarFill, cardFooter, certificatePicker, choices, control, el, errorOutput, fieldset, fieldHelp, helpNote, hint, iconButton, inputGroup,
	labeled, multiselect, pageStatus, panel, rememberPanel, repeater, repeatRow, statusPill, style, tab, tabs, toSwitch} from './ui.js';

// Optional Packages build their pages from this module (AGENTS.md: packages reuse System modules). The form primitives live in
// ui.js, which owns the look; they stay importable from here so a package page never depends on how the System splits its files.
export {button, choices, el, errorOutput, labeled};
export {actionLink, card, cardFooter, emptyState, formActions, hint, iconButton, linkTabs, modal, multiselect, panel, pillTabs, repeater,
	repeatRow, rowActions, style} from './ui.js';

/**
 * Field editors for settingsForm({fieldEditors: {byName: {...}}}). A list field shown as the shared multiselect: `labels` maps each
 * value to its label (default: the list's enum choices, labelled by the form's choiceLabels for the field).
 */
export function multiselectField(labels) {
	return (values, spec, name, descriptor) => {
		const choices = labels ?? (spec.items?.choices ?? []).map(value => [value, descriptor?.choiceLabels?.[name]?.[value] ?? value]);
		return multiselect(spec.label ?? name, choices, values, {help: spec.help, name});
	};
}

/** A string field shown as the shared certificate picker (items as for ui.certificatePicker; none/manage options passed on). */
export function certificateField(items, options = {}) {
	return (value, spec, name) => certificatePicker(spec.label ?? name, items, typeof value === 'string' ? value : '', {...options, name, help: spec.help});
}

export function settingsPanels(target, {id, label, sections, selected, change}) {
	const navigation = tabs(label);
	const panels = new Map();
	function show(active) {
		for (const [key, {link, panel}] of panels) {
			panel.hidden = key !== active;
			if (panel.hidden) link.removeAttribute('aria-current');
			else link.setAttribute('aria-current', 'location');
		}
	}
	for (const [key, title] of Object.entries(sections)) {
		const panel = el('div');
		panel.id = id + '-' + key;
		const link = el('a', translated(title));
		link.href = '#' + panel.id;
		link.addEventListener('click', event => {
			event.preventDefault();
			show(key);
			change(key);
		});
		navigation.append(link);
		panels.set(key, {link, panel});
	}
	target.append(navigation, ...[...panels.values()].map(({panel}) => panel));
	show(panels.has(selected) ? selected : panels.keys().next().value);
	return Object.fromEntries([...panels].map(([key, {panel}]) => [key, panel]));
}

/**
 * Gated raw fields (a registration's `rawFields`, the strong grant `<page grant>-advanced`): without the grant the named controls of a form
 * are read-only, with a notice (unless `notice` is false). `advanced` is the page's `advanced` value ({held, fields}); `descriptor` is the operation of the form.
 * Names are form fields, `list.member` for a member of a row list, or a bare member name of any row list. The server stays authoritative:
 * a save without the grant keeps the stored value whatever the browser sends.
 */
export function gateRawFields(root, advanced, descriptor, notice = true) {
	if (!advanced || advanced.held !== false) return false;
	const lock = control => {
		if (!control) return false;
		if (control.matches('textarea, input:not([type="checkbox"]):not([type="radio"])')) control.readOnly = true;
		else control.disabled = true;
		control.setAttribute('aria-readonly', 'true');
		return true;
	};
	const members = (list, key) => {
		const spec = descriptor?.fields?.[list]?.items?.fields?.[key];
		if (!spec) return false;
		const text = translated(spec.label ?? key);
		let found = false;
		for (const label of root.querySelectorAll('[data-computed="' + list + '"] label')) {
			if (label.textContent.trim().startsWith(text)) found = lock(label.control) || found;
		}
		return found;
	};
	let locked = false;
	for (const name of advanced.fields ?? []) {
		const [list, key] = name.includes('.') ? name.split('.') : [null, name];
		if (list) { locked = members(list, key) || locked; continue; }
		for (const control of root.querySelectorAll('[data-computed="' + key + '"]')) locked = lock(control) || locked;
		for (const [field, spec] of Object.entries(descriptor?.fields ?? {})) if (spec.items?.type === 'record') locked = members(field, key) || locked;
	}
	if (locked && notice) {
		const note = el('p', translated('Raw fields are read-only without the advanced privilege of this package.'));
		note.className = 'quiet';
		root.prepend(note);
	}
	return locked;
}

// One record as the cells of a repeater row: a hidden label per member keeps every control addressable by name.
function recordEditor(name, spec, values, labels = {}) {
	const group = el('div');
	group.dataset.computed = name;
	group.dataset.recordCells = '';
	const caption = el('span');
	caption.hidden = true;
	const controls = new Map();
	for (const [key, member] of Object.entries(spec.fields)) {
		const optionalBoolean = member.type === 'boolean' && !member.required;
		const input = optionalBoolean ? choices({choices:['true','false']}, values[key]) :
			member.type === 'enum' ? choices(member, values[key], labels?.[key]) : el('input');
		if ((optionalBoolean || member.type === 'enum') && !member.required) {
			input.add(new Option('Unspecified', ''), 0); input.value = values[key] ?? '';
		}
		if (member.type === 'boolean' && !optionalBoolean) { input.type = 'checkbox'; input.checked = values[key] === true; }
		else if (member.type !== 'enum' && !optionalBoolean) {
			input.type = member.type === 'integer' ? 'number' : 'text'; input.value = values[key] ?? '';
		}
		controls.set(key, labeled(group, member.label ?? key, input));
	}
	return {group, caption, columns: Object.values(spec.fields).map((member, index) => member.label ?? Object.keys(spec.fields)[index]), read: () => {
		const value = {};
		for (const [key, input] of controls) {
			const member = spec.fields[key];
			if (!member.required && input.value === '') continue;
			value[key] = member.type === 'integer' ? input.valueAsNumber :
				member.type === 'boolean' ? (member.required ? input.checked : input.value === 'true') : input.value;
		}
		return value;
	}};
}

// The 1.2 repeatable rows: label once, column headers for records, a trash button per row, move up/down icon buttons, "+ Add".
// Row numbering still goes into each control's (visually hidden) label, so "Tags 2" names the second row.
// `labels`: choice labels for enum items ({value: label}) or, for records, per member ({member: {value: label}}).
export function listEditor(name, spec, initial, availableRoles, roleDevices, roleLabels, labels) {
	const label = spec.label ?? name;
	const record = spec.items.type === 'record';
	const columns = record ? Object.entries(spec.items.fields).map(([key, member]) => member.label ?? key) : [];
	const help = [spec.minItems > 0 ? 'Select ' + spec.minItems + ' to ' + spec.maxItems + ' items.' : '', spec.help ?? ''].filter(Boolean).join(' ');
	const repeat = repeater(label, {columns, actionSlots: 3, help: help || undefined, activate: () => { if (list.children.length < spec.maxItems) add(); }});
	const {group, list} = repeat;
	group.dataset.computed = name;
	const rows = new WeakMap();
	const addItem = repeat.add;
	const renumber = () => {
		addItem.disabled = list.children.length >= spec.maxItems;
		[...list.children].forEach((entry, index, all) => {
			rows.get(entry).caption.textContent = label + ' ' + (index + 1);
			if (record) { entry.setAttribute('role', 'group'); entry.setAttribute('aria-label', label + ' ' + (index + 1)); }
			entry.querySelector('[data-up]').disabled = index === 0;
			entry.querySelector('[data-down]').disabled = index === all.length - 1;
		});
	};
	const add = (value, refresh = true) => {
		const item = spec.items;
		let input;
		let cells;
		let widget;
		if (item.type === 'record') {
			widget = recordEditor(name, item, value ?? {}, labels);
			cells = [...widget.group.children];
			for (const cell of cells) { const text = cell.querySelector('label'); if (text) text.classList.add('visually-hidden'); }
		} else if (['internalRole', 'assignedRole'].includes(item.format) && Array.isArray(availableRoles)) {
			input = control(el('select'));
			input.add(new Option(item.format === 'internalRole' ? 'Choose an internal interface' : 'Choose an assigned interface', ''));
			for (const role of availableRoles) if (typeof role === 'string') {
				const device = roleDevices?.[role];
				input.add(new Option(roleLabels?.[role] ?? (typeof device === 'string' ? role + ' (' + device + ')' : role), role));
			}
			if (value && !availableRoles.includes(value)) input.add(new Option(value + ' (unavailable)', value));
			input.value = value ?? '';
		} else if (item.type === 'enum') input = choices(item, value, labels);
		else {
			input = el('input');
			input.type = item.type === 'integer' ? 'number' : item.type === 'boolean' ? 'checkbox' : 'text';
			if (item.type === 'boolean') input.checked = value === true;
			else input.value = value ?? '';
			if (item.type === 'integer') { input.min = item.min; input.max = item.max; }
		}
		let entry;
		if (input) {
			const holder = el('div');
			labeled(holder, '', input);
			const caption = el('span');
			const text = input.parentElement.querySelector('label');
			text.classList.add('visually-hidden');
			text.prepend(caption);
			widget = {caption, read: () => item.type === 'boolean' ? input.checked : item.type === 'integer' ? input.valueAsNumber : input.value};
			cells = [holder.firstElementChild];
		}
		const up = iconButton('arrow-up', translated('Move up'), () => { list.insertBefore(entry, entry.previousElementSibling); renumber(); });
		const down = iconButton('arrow-down', translated('Move down'), () => { list.insertBefore(entry.nextElementSibling, entry); renumber(); });
		up.dataset.up = ''; down.dataset.down = '';
		entry = repeatRow(cells, up, down, iconButton('delete', translated('Remove'), () => { entry.remove(); renumber(); }, 'danger'));
		rows.set(entry, widget);
		list.append(entry);
		if (refresh) renumber();
	};
	for (const value of initial) add(value, false);
	renumber();
	return {group, read: () => [...list.children].map(row => rows.get(row).read())};
}

function capacity(bytes) {
	if (bytes > 0 && bytes % 1048576 === 0) return (bytes / 1048576) + ' MiB';
	if (bytes > 0 && bytes % 1024 === 0) return (bytes / 1024) + ' KiB';
	return bytes + (bytes === 1 ? ' byte' : ' bytes');
}

// The descriptor's words in the account's language; names, values and rules stay as the server sent them.
const words = labels => labels && Object.fromEntries(Object.entries(labels).map(([key, value]) => [key,
	typeof value === 'string' ? translated(value) : words(value)]));

function localized(spec) {
	const copy = {...spec};
	for (const key of ['label', 'help']) if (typeof copy[key] === 'string') copy[key] = translated(copy[key]);
	if (copy.items) copy.items = localized(copy.items);
	if (copy.fields) copy.fields = Object.fromEntries(Object.entries(copy.fields).map(([key, member]) => [key, localized(member)]));
	return copy;
}

// Core and Optional operations share field collection, transport, error display and authorization descriptors.
// `textareas`: names of string fields edited as multi-line text (keys, custom options).
// Boolean fields are switches (ui.labeled). In a page (not a dialog) a titled section is a collapsible panel, open unless it says
// `disclosure: true` without `open`; its state is remembered per page.
// `saveWhenChanged`: the save bar shows only while the entries differ from what was loaded.
// Returns {form, changed()}.
export function settingsForm(target, {operation, descriptor, values, title, submit, api, signal, saved, advanced, fieldEditors, sections = [],
	alwaysSubmit = [], accordion, textareas = [], danger = false, collapse = false, hidden = {}, saveWhenChanged = false}) {
	const section = el('section');
	section.append(el('h2', translated(title)));
	const form = el('form');
	if (descriptor.maxUploadBytes !== undefined) {
		form.append(hint(translated('Combined limit across all file fields is ') + capacity(descriptor.maxUploadBytes) + '.'));
	}
	const computed = {};
	const included = {};
	const refreshers = [];
	const controls = new Map();
	const fieldGroups = new Map();
	// `collapse` asks for the page-design default: every section collapsible, the first one open.
	const automatic = collapse === true && Boolean(accordion);
	const panelsMade = [];
	const inDialog = Boolean(target.closest?.('dialog'));
	for (const [position, described] of sections.entries()) {
		// With `accordion` a section that does not say otherwise is collapsible, the first one open (page design: more than
		// three panels, or more than two screens). Without it, a page section is collapsible and open.
		const implicit = !inDialog && described.disclosure === undefined && described.title !== undefined;
		const spec = automatic ? {...described, disclosure: true, open: described.open ?? position === 0}
			: implicit ? {...described, disclosure: true, open: described.open ?? true} : described;
		const container = panel(spec.title, spec.disclosure, {icon: spec.icon, description: spec.description, help: spec.help, note: spec.note});
		container.dataset.settingsSection = '';
		panelsMade.push(container);
		if (spec.disclosure) container.open = spec.open === true;
		// Remembered open state per page (the page-design accordion rule); an error still forces the panel open (showErrors).
		if (spec.disclosure) rememberPanel(container, accordion ?? 'page:' + location.pathname, spec.title, spec.open === true);
		const conditional = spec.alwaysVisible ? el('div') : container;
		if (conditional !== container) conditional.dataset.settingsSection = '';
		if (spec.visibleWhen) refreshers.push(() => { conditional.hidden = !controls.get(spec.visibleWhen)?.checked; });
		for (const name of spec.fields) {
			fieldGroups.set(name, {container, content: spec.alwaysVisible?.includes(name) ? container : conditional});
		}
	}
	const collapsible = panelsMade.filter(item => item instanceof HTMLDetailsElement);
	if (automatic && collapsible.length >= 4) {
		const tools = el('div');
		tools.dataset.accordionTools = '';
		tools.className = 'd-flex justify-content-end gap-3 mb-3';
		for (const [name, label, state] of [['expand-all', 'Expand all', true], ['collapse-all', 'Collapse all', false]]) {
			tools.append(iconButton(name, translated(label), () => { collapsible.forEach(item => { item.open = state; }); }));
		}
		form.append(tools);
	}
	const details = advanced && panel(advanced.label, true);
	let group = details;
	let replace;
	let loose;
	if (details) {
		details.open = advanced.fields.some(name => Object.hasOwn(values, name));
		if (Object.hasOwn(descriptor.fields, advanced.replace)) {
			replace = el('input');
			replace.type = 'checkbox';
			replace.dataset.computed = advanced.replace;
			computed[advanced.replace] = () => replace.checked;
			labeled(details, descriptor.fields[advanced.replace].label, replace);
			group = el('fieldset');
			group.disabled = true;
			details.append(group);
			replace.addEventListener('change', () => { group.disabled = !replace.checked; });
		}
	}
	const choiceLabels = words(descriptor.choiceLabels);
	for (const [name, described] of Object.entries(descriptor.fields)) {
		const spec = localized(described);
		if (replace && name === advanced.replace) continue;
		// `hidden`: submitted from the caller's value without a control; an undefined value of an optional field is left out.
		if (Object.hasOwn(hidden, name)) { computed[name] = hidden[name]; continue; }
		const errorId = operation + '-' + name + '-error';
		const grouped = details && advanced.fields.includes(name);
		const sectionGroup = fieldGroups.get(name);
		if (sectionGroup) {
			if (!sectionGroup.container.parentNode) form.append(sectionGroup.container);
			if (!sectionGroup.content.parentNode) sectionGroup.container.append(sectionGroup.content);
		}
		if (!grouped && !sectionGroup && !loose && spec.type !== 'revision') { loose = panel(); form.append(loose); }
		const parent = grouped ? group : sectionGroup?.content ?? loose ?? form;
		if (grouped && !details.parentNode) form.append(details);
		let content = parent;
		const customEditor = fieldEditors?.byName?.[name] ?? fieldEditors?.[spec.type];
		const addon = customEditor || spec.type === 'list' || spec.type === 'record' ? undefined : fieldType(spec);
		const built = addon && buildField(addon, spec, values[name], {
			name, errorId, options: descriptor.suggestions?.[name] ?? choiceLabels?.[name],
			report(message) { const output = document.getElementById(errorId); if (output) output.textContent = message; }
		});
		// An optional field with one simple control is ONE row: label, then the Include switch and the control on one line (the
		// control is disabled until the switch is on). Lists, files, text areas and composite controls keep a switch row of their own.
		const inline = !customEditor && !built?.composite && !['list', 'record', 'file'].includes(spec.type) && !textareas.includes(name);
		let inlineSwitch = null;
		if (spec.required === false && !alwaysSubmit.includes(name) && inline) {
			const include = toSwitch(el('input'));
			include.type = 'checkbox'; include.checked = !spec.sensitive && Object.hasOwn(values, name);
			include.setAttribute('aria-label', translated('Include ') + (spec.label ?? name));
			inlineSwitch = include;
			const conditions = (descriptor.checks ?? []).filter(check => check.field === name);
			const matches = check => {
				const other = controls.get(check.other);
				if (!other || other.matches(':disabled')) return false;
				const value = computed[check.other] ? computed[check.other]() : other.value;
				return value === check.equals;
			};
			let was = false;
			const sync = () => {
				const control = controls.get(name);
				if (!control) return;
				const forbidden = conditions.some(check => check.kind === 'forbiddenWhen' && matches(check));
				const required = conditions.some(check => check.kind === 'forbiddenWhen')
					&& conditions.some(check => check.kind === 'requiredWhen' && matches(check));
				include.hidden = forbidden || required;
				const row = control.closest('[data-field]');
				// Only a change of this condition touches the row: other rules (showWhen) hide rows too.
				if (row && forbidden !== was) { row.hidden = forbidden; was = forbidden; }
				control.disabled = forbidden || (!required && !include.checked);
				if (spec.sensitive && control.disabled) control.value = '';
			};
			refreshers.push(sync);
			included[name] = () => !controls.get(name)?.disabled && (!grouped || !replace || replace.checked);
		} else if (spec.required === false && !alwaysSubmit.includes(name)) {
			const include = toSwitch(el('input'));
			include.type = 'checkbox'; include.checked = !spec.sensitive && Object.hasOwn(values, name);
			labeled(parent, translated('Include ') + (spec.label ?? name), include);
			const optional = el('fieldset');
			const conditions = (descriptor.checks ?? []).filter(check => check.field === name);
			const matches = check => {
				const other = controls.get(check.other);
				if (!other || other.matches(':disabled')) return false;
				const value = computed[check.other] ? computed[check.other]() : other.value;
				return value === check.equals;
			};
			const sync = () => {
				const forbidden = conditions.some(check => check.kind === 'forbiddenWhen' && matches(check));
				const required = conditions.some(check => check.kind === 'forbiddenWhen')
					&& conditions.some(check => check.kind === 'requiredWhen' && matches(check));
				include.parentElement.hidden = forbidden || required;
				optional.hidden = forbidden;
				optional.disabled = forbidden || (!required && !include.checked);
				if (spec.sensitive && optional.disabled && controls.has(name)) controls.get(name).value = '';
			};
			refreshers.push(sync);
			included[name] = () => !optional.disabled && (!grouped || !replace || replace.checked);
			parent.append(optional);
			content = optional;
		}
		if (built?.composite) {
			computed[name] = built.read;
			built.inputs[0].dataset.computed = name;
			controls.set(name, built.inputs[0]);
			const holder = el('div');
			labeled(holder, spec.label ?? name, built.inputs[0]);
			const wrapper = holder.firstElementChild;
			const marker = el('span');
			built.inputs[0].replaceWith(marker);
			marker.replaceWith(inputGroup(...built.inputs));
			content.append(wrapper);
			if (spec.required !== false) wrapper.dataset.required = '';
		} else if (customEditor || spec.type === 'list' || spec.type === 'record') {
			const widget = customEditor ? customEditor(values[name] ?? (spec.type === 'string' ? '' : []), spec, name, {...descriptor, choiceLabels})
				: spec.type === 'record' ? recordEditor(name, spec, values[name] ?? {}, choiceLabels?.[name])
				: listEditor(name, spec, values[name] ?? [], values.availableRoles, values.roleDevices, values.roleLabels, choiceLabels?.[name]);
			widget.group.setAttribute('aria-describedby', errorId);
			computed[name] = widget.read;
			content.append(widget.group);
		} else if (spec.type === 'revision') {
			const revision = el('input');
			revision.type = 'hidden'; revision.name = name; revision.value = values[name] ?? '';
			content.append(revision);
		} else {
			let input;
			if (built) input = built.inputs[0];
			else if (spec.type === 'enum') input = choices(spec, values[name], choiceLabels?.[name]);
			else if (spec.type === 'string' && textareas.includes(name)) {
				input = el('textarea');
				input.rows = 6;
				input.spellcheck = false;
				input.value = values[name] ?? '';
				if (spec.sensitive) input.autocomplete = 'off';
			} else {
				input = el('input');
				input.type = {file: 'file', integer: 'number', boolean: 'checkbox', string: 'text'}[spec.type] ?? 'text';
				if (spec.type === 'file') {
					if (spec.itemFields) input.accept = '.json,application/json';
					input.multiple = spec.multiple === true;
				}
				else if (spec.sensitive) {
					input.type = 'password';
					input.autocomplete = 'new-password';
					input.spellcheck = false;
				}
				else if (spec.type === 'boolean') input.checked = values[name] === true;
				else input.value = values[name] ?? '';
				if (spec.min !== undefined) input.min = spec.min;
				if (spec.max !== undefined) input.max = spec.max;
			}
			if (spec.type === 'boolean') computed[name] = () => input.checked;
			else if (spec.type === 'integer') computed[name] = () => input.valueAsNumber;
			if (spec.type === 'string' && descriptor.suggestions?.[name]) {
				const suggestions = el('datalist');
				suggestions.id = errorId + '-choices';
				for (const [value, label] of Object.entries(descriptor.suggestions[name])) suggestions.append(new Option(label, value));
				input.setAttribute('list', suggestions.id);
				content.append(suggestions);
			} else if (spec.type === 'string' && spec.format === 'filename' && Array.isArray(values.files)) {
				const names = el('datalist');
				names.id = 'files-' + operation.replaceAll('.', '-');
				for (const file of values.files) if (typeof file === 'string') names.append(new Option(file, file));
				input.setAttribute('list', names.id);
				content.append(names);
			}
			if (Object.hasOwn(computed, name)) input.dataset.computed = name;
			else input.name = name;
			controls.set(name, input);
			input.setAttribute('aria-describedby', errorId);
			labeled(content, spec.label ?? (name === 'file' ? 'File' : name), input);
			if (inlineSwitch) {
				const line = el('div');
				line.dataset.inlineControls = '';
				input.before(line);
				line.append(inlineSwitch, input);
			}
			if (spec.required !== false && spec.type !== 'boolean' && !spec.sensitive && spec.minBytes !== 0) input.closest('[data-field]').dataset.required = '';
			if (spec.type === 'file' && spec.maxBytes) {
				const limit = spec.multiple ? 'Up to ' + spec.maxFiles + ' files, ' + capacity(spec.maxBytes) + ' each, ' +
					capacity(spec.maxTotalBytes ?? spec.maxBytes) + ' total.' : 'Maximum file size ' + capacity(spec.maxBytes) + '.';
				const limits = hint(limit + ' Filenames up to ' + (spec.maxNameBytes ?? 255) + ' UTF-8 bytes.');
				limits.id = errorId + '-limit';
				input.setAttribute('aria-describedby', limits.id + ' ' + errorId);
				content.append(limits);
			}
		}
		const output = errorOutput(name);
		output.id = errorId;
		const row = controls.get(name)?.closest('[data-field]');
		if (row && spec.help && row.dataset.switch === undefined) fieldHelp(row, spec.help, spec.label ?? name);
		(row && content.contains(row) ? row : (sectionGroup?.content ?? loose ?? form)).append(output);
	}
	const refresh = () => { for (const sync of refreshers) sync(); };
	form.addEventListener('change', refresh);
	form.addEventListener('input', refresh);
	refresh();
	const bar = cardFooter();
	bar.dataset.formActions = '';
	const submitter = style(el('button', translated(submit)), 'button');
	submitter.type = 'submit'; submitter.disabled = true;
	if (danger) submitter.className = '', style(submitter, 'button.danger');
	bar.append(submitter, errorOutput());
	if (!form.querySelector('input:not([type="hidden"]), select, textarea, [data-field], [data-repeat], [data-form-panel]')) bar.dataset.bare = '';
	form.append(bar);
	section.append(form);
	target.append(section);
	// What the person has entered, as text. The order of repeated rows counts; a list's own filter box does not.
	const entered = () => JSON.stringify([...form.elements].filter(item => !['submit', 'button', 'search', 'fieldset'].includes(item.type))
		.map(item => ['checkbox', 'radio'].includes(item.type) ? item.checked : item.value));
	let loaded = null;
	const changed = () => loaded !== null && entered() !== loaded;
	if (saveWhenChanged) {
		bar.hidden = true;
		const update = () => queueMicrotask(() => { bar.hidden = !changed(); });
		for (const type of ['input', 'change', 'click']) form.addEventListener(type, update);
	}
	registerForm(form, {descriptor, computed, included, signal, confirmation(body) {
		if (!(body instanceof FormData) || !Array.isArray(values.files)) return '';
		const files = [...body.values()].filter(file => file instanceof File && values.files.includes(file.name));
		return files.length ? 'Replace existing files? ' + files.map(file => file.name).join(', ') : '';
	}, async execute(body) {
		const receipt = await api.request(descriptor.path, {method: descriptor.method, command: operation, body, signal});
		if (!signal.aborted) await saved(receipt);
	}});
	// The shared dropdowns and field types have settled their first values by now.
	loaded = entered();
	return {form, changed};
}

// ---- Lists with one editor per record (page design "Lists") -------------------------------------------------------------

/** A command that needs no input, as an icon button of a table row: `values` are sent as they are. */
export function rowCommand({icon, label, command, descriptor, values, confirmation = '', api, signal, done, danger = false, disabled = false}) {
	const form = el('form');
	const submit = el('button', label);
	submit.type = 'submit';
	asIconButton(submit, icon, danger ? 'danger' : 'secondary');
	form.append(submit);
	for (const name of Object.keys(values)) if (name !== 'revision' && descriptor.fields?.[name]) {
		const output = errorOutput(name);
		output.classList.add('visually-hidden');
		form.append(output);
	}
	form.append(errorOutput());
	registerForm(form, {descriptor, signal, computed: Object.fromEntries(Object.keys(values).map(key => [key, () => values[key]])),
		confirmation: () => confirmation, async execute(body) {
			const receipt = await api.request(descriptor.path, {method: descriptor.method, command, body, signal});
			if (!signal.aborted) await done(receipt);
		}});
	if (disabled) submit.disabled = true;
	return form;
}

/**
 * The header Enable/Disable action and status pill of a page whose settings form (`form`, from settingsForm) holds the on/off
 * field `field`. The button sends exactly what Save sends, with only that field flipped from its saved state, through the form's
 * own command: staged pages stay staged, an Apply step stays an Apply step, and the server's refusal is shown in a toast and on
 * the field. Unsaved changes in the form travel with it, after a question. Disabling asks first unless `staged` (the change
 * only takes effect at Apply Changes).
 * name: what the pill calls the service ("DNS Resolver: Running"); short: the button ("Enable DNS Resolver").
 * installed, running, pending: the page's real state; running null means the page cannot tell.
 */
export function serviceToggle(signal, {form, changed = () => false, field = 'enable', name, short = name, enabled, installed = true, running = null,
	pending = false, staged = false}) {
	const words = {name: translated(name)};
	const state = !installed ? ['Not installed', 'warn']
		: running === true ? (enabled ? ['Running', 'pass'] : ['Disabled, still running', 'warn'])
		: !enabled ? ['Disabled', 'neutral']
		: running === false ? (pending ? ['Enabled, not applied', 'warn'] : ['Not running', 'warn']) : ['Enabled', 'pass'];
	const pill = statusPill(translated('{name}: ' + state[0], words), state[1]);
	const label = translated(enabled ? 'Disable {name}' : 'Enable {name}', {name: translated(short)});
	const action = style(el('button', label), 'button');
	action.type = 'button';
	action.prepend(icon('power'), ' ');
	action.addEventListener('click', () => runRegisteredForm(form, {
		reason: true,
		change: values => { values[field] = !enabled; },
		confirm: () => changed() ? translated('The unsaved changes on this page are saved together with this change. Continue?')
			: enabled && !staged ? translated('Disable {name}?', {name: translated(short)}) : '',
	}));
	pageStatus(signal, {status: pill, action});
}

/** The editor of one record in a wide dialog; `build(body)` puts its settingsForm there. Cancel joins the form's button row. */
export function editorDialog({host, signal}, build) {
	const dialog = modal({host, signal, className: 'is-wide'});
	const body = el('div');
	dialog.dialog.append(body);
	build(body);
	const form = body.querySelector('form');
	if (form) formCancel(form, () => dialog.close());
	const heading = body.querySelector('h2');
	if (heading) dialog.labelBy(heading);
	dialog.open();
	return dialog;
}

/** A System descriptor carries no field help; a page adds its own one-line texts (English, translated by settingsForm). */
export function withHelp(descriptor, help) {
	return {...descriptor, fields: Object.fromEntries(Object.entries(descriptor.fields).map(([name, spec]) =>
		[name, Object.hasOwn(help, name) ? {...spec, help: help[name]} : spec]))};
}

/** The buttons above a record list (Add and friends), right-aligned. */
export function listToolbar(...buttons) {
	return toolbar(toolbarFill(), ...buttons);
}
