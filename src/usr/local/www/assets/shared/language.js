/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Resource paths are fixed. Saved preference values and translated text never supply a URL or HTML.
let catalogue = {};
let generation = 0;
const originals = new WeakMap();

// The shell registers how to fetch the signed-in bundle (GET /api/v1/language?lang=<code>); this module holds no credentials.
let loadBundle = null;
let plurals = new Intl.PluralRules('en-US');

export function configureLanguage(load) { loadBundle = load; }

let tag = 'en-US';

/** The BCP 47 tag of the selected language (de-DE): dates, times and numbers follow it, not the browser's own setting. */
export function locale() { return tag; }

const formatters = new Map();
function formatter(kind, options) {
	const key = kind + tag + JSON.stringify(options ?? null);
	if (!formatters.has(key)) formatters.set(key, kind === 'number' ? new Intl.NumberFormat(tag, options) : new Intl.DateTimeFormat(tag, options));
	return formatters.get(key);
}

/** A date and time in the selected language; 24 hour clock where the language uses one (German, Danish). Seconds since the epoch. */
export function formatDateTime(seconds, options = {dateStyle: 'medium', timeStyle: 'medium'}) { return formatter('date', options).format(new Date(seconds * 1000)); }
export function formatDate(seconds, options = {dateStyle: 'medium'}) { return formatter('date', options).format(new Date(seconds * 1000)); }
export function formatTime(seconds = Date.now() / 1000, options = {timeStyle: 'medium'}) { return formatter('date', options).format(new Date(seconds * 1000)); }
export function formatNumber(value, options) { return formatter('number', options).format(value); }

// Headings, labels, paragraphs, buttons and table headers hold fixed interface text, so the element builders translate it; every
// other element shows what it is given (account data never goes through the catalogue).
const FIXED_TEXT = new Set(['h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'label', 'legend', 'summary', 'caption', 'th', 'dt', 'button', 'p', 'strong', 'small']);
export function elementText(tag, text) { return FIXED_TEXT.has(tag) ? message(text) : text; }

/** Load the catalogue of a language from the server. English, an unknown code or a failed request leave the built-in English text. */
export async function setLanguage(code) {
	const requested = ++generation;
	let bundle = null;
	if (code && loadBundle) {
		try {
			bundle = await loadBundle(code);
		} catch {
			// Keep the built-in English strings usable if the catalogue cannot be loaded.
		}
	}
	if (requested !== generation) return false;
	const messages = bundle?.messages && typeof bundle.messages === 'object' ? bundle.messages : {};
	const bundleTag = typeof bundle?.meta?.tag === 'string' ? bundle.meta.tag : 'en-US';
	try {
		plurals = new Intl.PluralRules(bundleTag);
	} catch {
		plurals = new Intl.PluralRules('en-US');
	}
	const changed = document.documentElement.lang !== bundleTag;
	catalogue = messages;
	tag = bundleTag;
	document.documentElement.lang = bundleTag;
	return changed;
}

// A plural entry is an object of forms (zero, one, two, few, many, other); the form follows values.count.
function entryText(entry, values) {
	if (typeof entry === 'string') return entry;
	const count = Number(values?.count);
	return (Number.isFinite(count) && entry[plurals.select(count)]) || entry.other;
}

// The language pickers label a machine translation as "<native name> (machine translated)" (Catalogues::choices); the suffix
// has one catalogue entry, whatever the language name.
const MACHINE_LABEL = /^(.+) \(machine translated\)$/;

export function message(english, values) {
	if (!Object.hasOwn(catalogue,english) && Object.hasOwn(catalogue,'{language} (machine translated)')) {
		const labelled = MACHINE_LABEL.exec(english);
		if (labelled) return message('{language} (machine translated)',{language: labelled[1]});
	}
	const text = Object.hasOwn(catalogue,english) ? entryText(catalogue[english],values) : english;
	return values ? text.replace(/\{(\w+)\}/g,(match,key)=>Object.hasOwn(values,key) ? String(values[key]) : match) : text;
}

// Sentences the server builds (errors, receipts, reports) arrive translated: the server answers in the language of the
// account. This is the name callers use for text that may have come from the server; it is a plain message().
export const serverMessage = message;

/** Mark only fixed interface copy. Preserve icons, shortcuts, input values and account-provided text. */
export function translateStatic(root) {
	for (const element of root.querySelectorAll('[data-i18n]')) {
		let slots = originals.get(element);
		if (!slots) {
			slots = [];
			for (const node of element.childNodes) {
				if (node.nodeType === Node.TEXT_NODE && node.textContent.trim()) slots.push([node,node.textContent]);
			}
			for (const attribute of ['aria-label','title','placeholder']) {
				if (element.hasAttribute(attribute)) slots.push([attribute,element.getAttribute(attribute)]);
			}
			originals.set(element,slots);
		}
		for (const [target,source] of slots) {
			if (typeof target === 'string') element.setAttribute(target,message(source));
			else target.textContent = source.replace(/\S(?:[\s\S]*\S)?/,text=>message(text));
		}
	}
}
