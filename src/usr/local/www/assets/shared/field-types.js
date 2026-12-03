/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Field-type addons. A descriptor field picks its input by `widget` (an explicit type name) or else by its `format`; the type
// renders the input(s) from ui.js roles and reads the combined text value the server expects. settingsForm uses this registry
// unless a page supplies its own fieldEditors. Add a type with registerFieldType; see planning/webui-field-types.md.
import {validFormat} from './formats.js';
import {control, el, markInvalid} from './ui.js';
import {message as translated} from './language.js';

const types = new Map();
export const invalidMessage = 'Enter a value in the specified network format.';

// matches(spec): true when the type handles a descriptor field that names no widget (normally by spec.format).
// render(spec, value, ctx): returns {inputs: [HTMLElement, ...], composite: boolean, ...state}. inputs[0] carries the label.
//   A non-composite widget is one control that the form submits by name like any plain input.
//   A composite widget joins several controls; settingsForm reads it through read(widget).
// invalid: the message shown for an invalid value, when it is not the network-format one (translated by the caller's catalogue).
// read(widget): the combined value. validate(widget): optional, true/false for the current value (empty counts as valid).
export function registerFieldType(name, {matches, render, read, validate, invalid}) {
	if (types.has(name)) throw new Error('Field type already registered: ' + name);
	types.set(name, {name, matches, render, read, validate, invalid});
}

export function fieldType(spec) {
	if (spec.widget !== undefined) return types.get(spec.widget);
	if (!['string', 'integer'].includes(spec.type)) return undefined;
	for (const type of types.values()) if (type.matches?.(spec)) return type;
	return undefined;
}

export function fieldTypeNames() { return [...types.keys()]; }

// Build the widget for a spec and wire live validation. ctx: {name, errorId, options, report(message)}.
export function buildField(type, spec, value, ctx) {
	const widget = type.render(spec, value, ctx);
	widget.type = type;
	widget.read = () => type.read(widget);
	if (type.validate) {
		// While typing a corrected value clears the message; the full check runs on change. Clearing only on input keeps the
		// layout still between mouse-down (blur, change) and mouse-up on a button below the field.
		const check = typing => {
			const ok = type.validate(widget);
			if (typing && !ok) return;
			for (const input of widget.inputs) markInvalid(input, !ok);
			ctx.report?.(ok ? '' : type.invalid ? translated(type.invalid) : invalidMessage);
		};
		for (const input of widget.inputs) {
			input.addEventListener('input', () => check(true));
			input.addEventListener('change', () => check(false));
		}
	}
	for (const input of widget.inputs) input.setAttribute('aria-describedby', ctx.errorId);
	return widget;
}

function text(spec, attributes = {}) {
	const input = el('input');
	input.type = 'text';
	input.autocomplete = 'off'; input.spellcheck = false; input.autocapitalize = 'none';
	for (const [key, value] of Object.entries(attributes)) input[key] = value;
	return input;
}

const family = {ip: 'either', ipv4: 'v4', ipv6: 'v6', ipBind: 'either', ipv4Unicast: 'v4', ipv6RoutedHost: 'v6'};
const cidrFamily = {ipCidr: 'either', ipNetwork: 'either', ipv4Cidr: 'v4', ipv4Network: 'v4', ipv6Cidr: 'v6', ipv6Network: 'v6'};
const formatText = widget => widget.inputs[0].value.trim();
const formatValid = widget => formatText(widget) === '' || validFormat(formatText(widget), widget.format);

function simple(name, formats, make, invalid) {
	registerFieldType(name, {
		matches: spec => formats.includes(spec.format),
		render(spec, value) {
			const input = make(spec);
			input.value = value ?? '';
			return {inputs: [input], composite: false, format: spec.format};
		},
		read: widget => widget.inputs[0].value,
		validate: formatValid,
		invalid
	});
}

// A single address. The format decides the family: ipv4, ipv6, or either (ip).
simple('ip', Object.keys(family), spec => text(spec, {
	inputMode: 'text', maxLength: 64,
	placeholder: {v4: '192.0.2.1', v6: '2001:db8::1', either: ''}[family[spec.format]]
}));
simple('mac', ['mac', 'dhcpMac'], spec => text(spec, {maxLength: 17, placeholder: '00:00:00:00:00:00'}));
simple('clockTime', ['clockTime'], spec => text(spec, {maxLength: 5, inputMode: 'numeric', placeholder: 'HH:MM'}), 'Enter a time as HH:MM, for example 03:00.');
simple('hostname', ['hostname', 'dnsDomain', 'dnsLabel'], spec => text(spec, {maxLength: spec.format === 'dnsLabel' ? 63 : 253}));

// A port number, chosen only by spec.widget = 'port' on an integer field.
registerFieldType('port', {
	render(spec, value) {
		const input = el('input');
		input.type = 'number'; input.min = 1; input.max = 65535; input.step = 1; input.inputMode = 'numeric';
		input.value = value ?? '';
		return {inputs: [input], composite: false};
	},
	read: widget => widget.inputs[0].valueAsNumber,
	validate(widget) {
		const number = widget.inputs[0].valueAsNumber;
		return Number.isNaN(number) || (Number.isInteger(number) && number >= 1 && number <= 65535);
	}
});

// A port range 'from:to' (one port when both ends match), chosen by spec.widget = 'portRange' on a string field.
export function validPortRange(value) {
	const match = /^([0-9]{1,5})(?::([0-9]{1,5}))?$/.exec(value);
	if (!match) return false;
	const [from, to] = [Number(match[1]), Number(match[2] ?? match[1])];
	return from >= 1 && to <= 65535 && from <= to;
}
registerFieldType('portRange', {
	render(spec, value) {
		const [from, to = from] = String(value ?? '').split(':');
		const make = (label, initial) => {
			const input = el('input');
			input.type = 'number'; input.min = 1; input.max = 65535; input.step = 1; input.inputMode = 'numeric';
			input.value = initial ?? '';
			if (label) input.setAttribute('aria-label', label);
			return control(input);
		};
		return {inputs: [make('', from), make('Last port', to)], composite: true};
	},
	read(widget) {
		const [from, to] = widget.inputs.map(input => input.value.trim());
		if (from === '' && to === '') return '';
		return to === '' || to === from ? from : from + ':' + to;
	},
	validate(widget) {
		const value = widget.read();
		return value === '' || validPortRange(value);
	}
});

// Address plus prefix length. The prefix choices follow the address family (0-32 for IPv4, 0-128 for IPv6).
registerFieldType('cidr', {
	matches: spec => Object.hasOwn(cidrFamily, spec.format),
	render(spec, value) {
		const slash = String(value ?? '').lastIndexOf('/');
		const address = slash < 0 ? String(value ?? '') : value.slice(0, slash);
		const prefix = slash < 0 ? '' : value.slice(slash + 1);
		const kind = cidrFamily[spec.format];
		const input = text(spec, {maxLength: 64, value: address, placeholder: {v4: '192.0.2.0', v6: '2001:db8::', either: ''}[kind]});
		const select = el('select');
		select.setAttribute('aria-label', translated('Prefix length'));
		const widget = {inputs: [input, select], composite: true, format: spec.format, kind};
		let wasSix;
		const fill = () => {
			const six = kind === 'v6' || (kind === 'either' && input.value.includes(':'));
			if (six === wasSix) return;
			const longest = six ? 128 : 32;
			const keep = (wasSix === undefined && prefix) || String(six ? 64 : 24);
			wasSix = six;
			select.replaceChildren();
			for (let length = 0; length <= longest; length++) select.add(new Option('/' + length, String(length)));
			select.value = Number(keep) <= longest ? keep : String(longest);
			control(select);
		};
		fill();
		// A typed or pasted 'address/prefix' moves its digits into the select. Typed keystrokes wait for change so that
		// '10.0.0.0/2' is not split before the '4' arrives; a prefix that is not digits stays in the box for the format error.
		widget.absorb = () => {
			const match = /^(.*)\/([0-9]+)$/.exec(input.value.trim());
			if (!match) return;
			input.value = match[1];
			fill();
			select.value = String(Math.min(Number(match[2]), select.options.length - 1));
		};
		input.addEventListener('input', event => {
			if (event.inputType !== 'insertText') widget.absorb();
			fill();
		});
		input.addEventListener('change', widget.absorb);
		input.addEventListener('paste', () => setTimeout(widget.absorb));
		return widget;
	},
	read(widget) {
		const [input, select] = widget.inputs;
		widget.absorb();
		const address = input.value.trim();
		return address === '' ? '' : address + '/' + select.value;
	},
	validate(widget) {
		const value = widget.read();
		return value === '' || validFormat(value, widget.format);
	}
});

// A choice among named objects (aliases, interfaces): options come from ctx.options (value -> label) or spec.choices.
function picker(name) {
	registerFieldType(name, {
		render(spec, value, ctx) {
			const options = ctx.options ?? Object.fromEntries((spec.choices ?? []).map(choice => [choice, choice]));
			const select = el('select');
			if (spec.required === false || value === undefined || value === '') select.add(new Option('', ''));
			for (const [key, label] of Object.entries(options)) select.add(new Option(label, key));
			select.value = value ?? '';
			return {inputs: [select], composite: false};
		},
		read: widget => widget.inputs[0].value
	});
}
picker('alias');
picker('interface');
