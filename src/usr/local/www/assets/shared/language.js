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

// Catalogue keys with placeholders, as patterns for the sentences the server builds. Longer fixed text is tried first.
let patterns = null;
let patternsOf = null;

function serverPatterns() {
	if (patternsOf !== catalogue) {
		patternsOf = catalogue;
		patterns = Object.keys(catalogue).filter(key => /\{\w+\}/.test(key) && (key.replace(/\{\w+\}/g, '').trim().length > 5 || key.includes('}; it {')))
			.sort((a, b) => b.replace(/\{\w+\}/g, '').length - a.replace(/\{\w+\}/g, '').length)
			.map(key => {
				const names = [];
				const source = key.split(/(\{\w+\})/).map(part => {
					const name = /^\{(\w+)\}$/.exec(part);
					if (!name) return part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
					names.push(name[1]);
					// A device name or a number is one word, so it can follow another placeholder.
					return ['device', 'number'].includes(name[1]) ? '([^ ]+)' : '(.+?)';
				}).join('');
				return {key, names, expression: new RegExp('^' + source + '$')};
			});
	}
	return patterns;
}

/** A sentence from the server: a fixed one, or one whose key has placeholders for the names and numbers in it. */
export function serverMessage(text) {
	if (typeof text !== 'string' || Object.hasOwn(catalogue, text)) return message(text);
	for (const {key, names, expression} of serverPatterns()) {
		const found = expression.exec(text);
		if (found) return message(key, Object.fromEntries(names.map((name, index) => [name, serverPart(found[index + 1])])));
	}
	return text;
}

// A name or number inside such a sentence, or a sentence of its own (a reason, often without its final period).
function serverPart(text) {
	if (!text.includes(' ')) return message(text);
	const translated = serverMessage(text);
	if (translated !== text) return translated;
	const sentence = serverMessage(text + '.');
	return sentence === text + '.' ? text : sentence.replace(/\.$/, '');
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
