/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Resource paths are fixed. Saved preference values and translated text never supply a URL or HTML.
let catalogue = {};
let generation = 0;
const originals = new WeakMap();

export async function setLanguage(code) {
	const requested = ++generation;
	let messages = {};
	let tag = 'en-US';
	if (code === 'de_DE') {
		try {
			messages = (await import('../locales/de.js')).default;
			tag = 'de-DE';
		} catch {
			// Keep the built-in English strings usable if the optional catalogue cannot be loaded.
		}
	}
	if (requested !== generation) return false;
	const changed = document.documentElement.lang !== tag;
	catalogue = messages;
	document.documentElement.lang = tag;
	return changed;
}

export function message(english, values) {
	const text = Object.hasOwn(catalogue,english) ? catalogue[english] : english;
	return values ? text.replace(/\{(\w+)\}/g,(match,key)=>Object.hasOwn(values,key) ? String(values[key]) : match) : text;
}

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
