/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// What the Traffic Shaper tabs share: reading the page data, the Apply Changes box, labels and the form fields of an editor.
import {applyChanges} from '../shared/apply-changes.js';
import {message as t} from '../shared/language.js';
import {el, errorOutput, labeled} from '../shared/ui.js';

export const UNITS = {b: 'bit/s', Kb: 'Kbit/s', Mb: 'Mbit/s', Gb: 'Gbit/s', '%': '%'};

export function rate(value, unit) {
	if (value === undefined || value === '') return '';
	return unit === '%' ? value + '%' : value + ' ' + (UNITS[unit] ?? unit ?? '');
}

// The page data, the forms and the Apply Changes box. Null when the page was left meanwhile.
export async function load({target, api, signal}, path) {
	const [data, registry] = await Promise.all([api.request('/api/v1' + path, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return null;
	await applyChanges(target, {operations: registry.operations, operation: 'applyFirewallRules', api, signal});
	return signal.aborted ? null : {data, operations: registry.operations};
}

// One labelled control of a hand built editor: `data-computed` lets the shared client place the server's field error on it.
export function field(container, name, label, control, help) {
	control.dataset.computed = name;
	labeled(container, label, control);
	if (help) {
		const line = el('p', help);
		line.className = 'form-text';
		control.closest('[data-field]').append(line);
	}
	container.append(errorOutput(name));
	return control;
}

export function textInput(value, maxLength) {
	const input = el('input');
	input.value = value ?? '';
	if (maxLength) input.maxLength = maxLength;
	return input;
}

export function numberInput(value, min, max, step) {
	const input = el('input');
	input.type = 'number';
	if (min !== undefined) input.min = min;
	if (max !== undefined) input.max = max;
	if (step) input.step = step;
	input.value = value ?? '';
	return input;
}

export function checkInput(checked) {
	const input = el('input');
	input.type = 'checkbox';
	input.checked = Boolean(checked);
	return input;
}

export function selectInput(options, value) {
	const input = el('select');
	for (const [key, label] of options) input.add(new Option(label, key));
	input.value = value ?? options[0]?.[0] ?? '';
	return input;
}

export const unitSelect = (value, percent) => selectInput(Object.entries(UNITS).filter(([key]) => percent || key !== '%').map(([key, label]) => [key, t(label)]), value || 'Mb');

// The value of a text control for a command: an empty one is left out.
export const text = control => () => control.disabled || control.value.trim() === '' ? undefined : control.value.trim();
export const flag = control => () => control.disabled ? undefined : control.checked;

export function head(table, columns) {
	const row = table.createTHead().insertRow();
	for (const title of columns) {
		const cell = el('th', title ? t(title) : '');
		cell.scope = 'col';
		if (title === 'Actions') cell.className = 'fs-actions-col';
		row.append(cell);
	}
}

export function writeQuery(values) {
	const query = new URLSearchParams(location.search);
	for (const [key, value] of Object.entries(values)) {
		if (value) query.set(key, value);
		else query.delete(key);
	}
	history.replaceState(history.state, '', location.pathname + (query.size ? '?' + query : ''));
}
