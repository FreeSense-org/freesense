/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// The one dropdown of the WebUI. Every native <select> is enhanced in place: the native element stays in the form as the source
// of the value (same name, value, change events, validation, reset and programmatic changes) and is hidden; a combobox button and
// a listbox popup present it. The popup is a manual popover (top layer), so it is never clipped by panels, sticky bars or modals,
// and it opens upward when there is no room below. Lists of more than twelve options get a search field.
//
// A select opts out with data-native; multiple selects and list boxes (size > 1) are left alone.
import {message} from './language.js';
import {icon} from './icons.js';

export const searchThreshold = 12;
const typeAheadMs = 700;
const valueSetter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value');
const indexSetter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'selectedIndex');
const enhanced = new WeakMap();
let serial = 0;
let openSelect = null;

function make(tag, className, text) {
	const node = document.createElement(tag);
	if (className) node.className = className;
	if (text !== undefined) node.textContent = text;
	return node;
}

export function eligible(select) {
	return select instanceof HTMLSelectElement && !select.multiple && !(select.size > 1) && !('native' in select.dataset);
}

// Enhance one select. Returns its widget handle ({trigger, open, close, sync}).
export function enhanceSelect(select) {
	if (!eligible(select)) return null;
	if (enhanced.has(select)) return enhanced.get(select);
	const id = 'fs-select-' + (++serial);
	const holder = make('div', 'fs-select');
	holder.dataset.select = '';
	const trigger = make('button', 'form-control fs-select-trigger');
	trigger.type = 'button';
	trigger.id = (select.id || id) + '-trigger';
	trigger.setAttribute('role', 'combobox');
	trigger.setAttribute('aria-haspopup', 'listbox');
	trigger.setAttribute('aria-expanded', 'false');
	trigger.setAttribute('aria-controls', id + '-list');
	const text = make('span', 'fs-select-text');
	trigger.append(text);
	trigger.nativeSelect = select;
	const popup = make('div', 'fs-select-popup');
	popup.id = id + '-popup';
	popup.setAttribute('popover', 'manual');
	popup.hidden = true;
	const list = make('div', 'fs-select-list');
	list.id = id + '-list';
	list.setAttribute('role', 'listbox');
	list.tabIndex = -1;
	const empty = make('div', 'fs-select-empty');
	empty.hidden = true;
	const live = make('span', 'visually-hidden');
	live.setAttribute('role', 'status');
	live.setAttribute('aria-live', 'polite');
	popup.append(list, empty);
	holder.append(trigger, popup, live);
	select.after(holder);
	const focused = document.activeElement === select;
	select.classList.add('fs-select-native');
	select.tabIndex = -1;
	select.setAttribute('aria-hidden', 'true');
	// The label belongs to the control a person uses, so clicking it focuses the dropdown and assistive technology reads its name.
	for (const label of [...select.labels ?? []]) label.htmlFor = trigger.id;

	if (focused) trigger.focus({preventScroll: true});

	let options = [];
	let search = null;
	let active = -1;
	let built = false;
	let buffer = '';
	let bufferTimer = 0;
	const swatches = 'swatches' in select.dataset;

	const entries = () => [...select.querySelectorAll('option')];
	const visible = () => options.filter(item => !item.node.hidden);
	const selectedEntry = () => entries().find(option => option.selected);

	function sync() {
		const current = selectedEntry();
		text.replaceChildren();
		if (swatches) {
			const swatch = make('span', 'accent-swatch');
			swatch.dataset.swatch = select.value;
			text.append(swatch);
		}
		text.append(document.createTextNode(current?.text.trim() || ' '));
		trigger.disabled = select.disabled;
		trigger.required = select.required;
		holder.hidden = select.hidden;
		holder.style.display = select.style.display;
		trigger.classList.toggle('is-invalid', select.classList.contains('is-invalid'));
		for (const name of ['aria-invalid', 'aria-describedby', 'aria-required']) {
			if (select.hasAttribute(name)) trigger.setAttribute(name, select.getAttribute(name));
			else trigger.removeAttribute(name);
		}
		// The name belongs to the control a person uses; the hidden select must not answer to it as well.
		if (select.hasAttribute('aria-label')) {
			trigger.setAttribute('aria-label', select.getAttribute('aria-label'));
			select.removeAttribute('aria-label');
		}
		for (const item of options) item.node.setAttribute('aria-selected', String(item.option.selected));
	}

	function build() {
		list.replaceChildren();
		options = [];
		let groups = 0;
		for (const child of select.children) {
			if (child instanceof HTMLOptGroupElement) {
				const group = make('div', 'fs-select-group');
				group.setAttribute('role', 'group');
				const heading = make('div', 'fs-select-heading', child.label);
				heading.id = id + '-group-' + (++groups);
				heading.setAttribute('role', 'presentation');
				group.setAttribute('aria-labelledby', heading.id);
				group.append(heading);
				list.append(group);
				for (const option of child.children) addOption(option, group, child.disabled);
			} else if (child instanceof HTMLOptionElement) addOption(child, list, false);
		}
		built = true;
		empty.textContent = message('No matches');
	}

	function addOption(option, parent, groupDisabled) {
		const node = make('div', 'fs-select-option');
		node.id = id + '-option-' + options.length;
		node.setAttribute('role', 'option');
		node.dataset.value = option.value;
		const mark = make('span', 'fs-select-check');
		mark.setAttribute('aria-hidden', 'true');
		mark.append(icon('check'));
		node.append(mark);
		if (swatches) {
			const swatch = make('span', 'accent-swatch');
			swatch.dataset.swatch = option.value;
			node.append(swatch);
		}
		node.append(make('span', 'fs-select-label', option.text.trim() || ' '));
		const disabled = option.disabled || groupDisabled;
		if (disabled) node.setAttribute('aria-disabled', 'true');
		node.setAttribute('aria-selected', String(option.selected));
		parent.append(node);
		options.push({node, option, disabled, label: option.text.trim().toLowerCase()});
	}

	function setActive(index, scroll = true) {
		const shown = visible();
		for (const item of options) item.node.classList.remove('fs-select-active');
		const item = shown[index];
		active = item ? index : -1;
		const target = search ?? trigger;
		if (!item) { target.removeAttribute('aria-activedescendant'); return; }
		item.node.classList.add('fs-select-active');
		target.setAttribute('aria-activedescendant', item.node.id);
		trigger.setAttribute('aria-activedescendant', item.node.id);
		if (scroll) item.node.scrollIntoView({block: 'nearest'});
	}

	function step(from, direction) {
		const shown = visible();
		for (let index = from + direction; index >= 0 && index < shown.length; index += direction) if (!shown[index].disabled) return index;
		return from;
	}

	function place() {
		const rect = trigger.getBoundingClientRect();
		const gap = 4;
		const room = {below: innerHeight - rect.bottom - gap - 8, above: rect.top - gap - 8};
		const wanted = Math.min(popup.scrollHeight || 0, 320);
		const up = room.below < Math.min(wanted, 220) && room.above > room.below;
		const space = Math.max(120, up ? room.above : room.below);
		popup.dataset.placement = up ? 'up' : 'down';
		popup.style.left = Math.max(4, Math.min(rect.left, innerWidth - Math.min(rect.width, innerWidth - 8) - 4)) + 'px';
		popup.style.width = Math.min(Math.max(rect.width, 160), innerWidth - 8) + 'px';
		popup.style.maxHeight = Math.min(space, 360) + 'px';
		popup.style.top = up ? 'auto' : rect.bottom + gap + 'px';
		popup.style.bottom = up ? innerHeight - rect.top + gap + 'px' : 'auto';
	}

	const isOpen = () => !popup.hidden;
	const reposition = event => { if (!popup.contains(event.target)) place(); };

	function open() {
		if (select.disabled || isOpen()) return;
		if (openSelect && openSelect !== api) openSelect.close(false);
		if (!built) build();
		sync();
		const total = options.length;
		if (total > searchThreshold && !search) {
			search = make('input', 'fs-select-search');
			search.type = 'search';
			search.autocomplete = 'off';
			search.spellcheck = false;
			search.setAttribute('role', 'combobox');
			search.setAttribute('aria-controls', list.id);
			search.setAttribute('aria-expanded', 'true');
			search.setAttribute('aria-autocomplete', 'list');
			search.setAttribute('aria-label', message('Search'));
			search.placeholder = message('Search');
			popup.prepend(search);
			search.addEventListener('input', filter);
			search.addEventListener('keydown', keys);
		}
		if (search) search.value = '';
		for (const item of options) item.node.hidden = false;
		for (const group of list.querySelectorAll('.fs-select-group')) group.hidden = false;
		empty.hidden = true;
		popup.hidden = false;
		try { popup.showPopover(); } catch { /* A browser without popovers shows the fixed popup in the page. */ }
		holder.dataset.open = '';
		trigger.setAttribute('aria-expanded', 'true');
		trigger.setAttribute('aria-owns', list.id);
		openSelect = api;
		place();
		const selected = visible().findIndex(item => item.option.selected);
		setActive(selected >= 0 ? selected : step(-1, 1));
		if (search) search.focus({preventScroll: true});
		addEventListener('resize', place);
		addEventListener('scroll', reposition, true);
	}

	function close(focus = true) {
		if (!isOpen()) return;
		try { popup.hidePopover(); } catch { /* Not shown as a popover. */ }
		popup.hidden = true;
		delete holder.dataset.open;
		trigger.setAttribute('aria-expanded', 'false');
		trigger.removeAttribute('aria-activedescendant');
		trigger.removeAttribute('aria-owns');
		removeEventListener('resize', place);
		removeEventListener('scroll', reposition, true);
		if (openSelect === api) openSelect = null;
		if (focus) trigger.focus({preventScroll: true});
	}

	function commit(item) {
		if (!item || item.disabled) return;
		const changed = !item.option.selected;
		valueSetter.set.call(select, item.option.value);
		close();
		sync();
		if (changed) {
			select.dispatchEvent(new Event('input', {bubbles: true}));
			select.dispatchEvent(new Event('change', {bubbles: true}));
			live.textContent = '';
			requestAnimationFrame(() => { live.textContent = item.option.text.trim() + ' ' + message('selected'); });
		}
	}

	function filter() {
		const needle = search.value.trim().toLowerCase();
		let count = 0;
		for (const item of options) {
			const match = needle === '' || item.label.includes(needle) || item.option.value.toLowerCase().includes(needle);
			item.node.hidden = !match;
			if (match) count++;
		}
		for (const group of list.querySelectorAll('.fs-select-group')) group.hidden = ![...group.querySelectorAll('.fs-select-option')].some(node => !node.hidden);
		empty.hidden = count > 0;
		live.textContent = count === 0 ? message('No matches') : message('{count} matches', {count});
		setActive(visible().findIndex(item => !item.disabled));
	}

	function keys(event) {
		const shown = visible();
		let handled = true;
		if (event.key === 'ArrowDown') setActive(active < 0 ? step(-1, 1) : step(active, 1));
		else if (event.key === 'ArrowUp') setActive(active < 0 ? step(shown.length, -1) : step(active, -1));
		else if (event.key === 'Home' && !(event.target === search)) setActive(step(-1, 1));
		else if (event.key === 'End' && !(event.target === search)) setActive(step(shown.length, -1));
		else if (event.key === 'PageDown') setActive(step(Math.min(active + 7, shown.length - 2), 1));
		else if (event.key === 'PageUp') setActive(step(Math.max(active - 7, 1), -1));
		else if (event.key === 'Enter' || (event.key === ' ' && event.target !== search)) commit(shown[active]);
		else if (event.key === 'Escape') { event.stopPropagation(); close(); }
		else if (event.key === 'Tab') { close(false); handled = false; }
		else if (event.key.length === 1 && !event.ctrlKey && !event.metaKey && !event.altKey && event.target !== search) {
			typeAhead(event.key);
		} else handled = false;
		if (handled) event.preventDefault();
	}

	// Type-ahead on the trigger or list: a quick run of letters jumps to the next option starting with them. Closed, it selects like a
	// native select does.
	function typeAhead(letter) {
		clearTimeout(bufferTimer);
		bufferTimer = setTimeout(() => { buffer = ''; }, typeAheadMs);
		buffer += letter.toLowerCase();
		if (!built) build();
		const pool = isOpen() ? visible() : options;
		const from = pool.findIndex(item => item.node.getAttribute('aria-selected') === 'true' || item.node.classList.contains('fs-select-active'));
		const order = [...pool.keys()].map(index => (index + (buffer.length > 1 ? from : from + 1) + pool.length) % pool.length);
		const found = order.find(index => !pool[index].disabled && pool[index].label.startsWith(buffer));
		if (found === undefined) return;
		if (isOpen()) setActive(found);
		else commit(pool[found]);
	}

	trigger.addEventListener('click', () => (isOpen() ? close() : open()));
	trigger.addEventListener('keydown', event => {
		if (isOpen()) { keys(event); return; }
		if (['ArrowDown', 'ArrowUp', 'Enter', ' ', 'Home', 'End'].includes(event.key)) { event.preventDefault(); open(); }
		else if (event.key.length === 1 && !event.ctrlKey && !event.metaKey && !event.altKey) { event.preventDefault(); typeAhead(event.key); }
	});
	popup.addEventListener('pointermove', event => {
		const node = event.target.closest('.fs-select-option');
		const index = visible().findIndex(item => item.node === node);
		if (index >= 0 && index !== active && !visible()[index].disabled) setActive(index, false);
	});
	popup.addEventListener('click', event => {
		event.preventDefault(); // inside a wrapping <label> the click would otherwise reach the button again
		const node = event.target.closest('.fs-select-option');
		if (node) commit(options.find(item => item.node === node));
	});
	popup.addEventListener('keydown', event => { if (event.target !== search) keys(event); });
	popup.addEventListener('mousedown', event => { if (event.target !== search) event.preventDefault(); });
	trigger.addEventListener('blur', () => {
		// A blur to nowhere (not into the popup) closes it; clicking an option does not move focus out of the widget.
		setTimeout(() => { if (isOpen() && !holder.contains(document.activeElement)) close(false); }, 0);
	});
	select.addEventListener('change', sync);

	// Keep the native element the source of truth: programmatic value changes, option changes, form reset and attributes.
	Object.defineProperty(select, 'value', {configurable: true, get() { return valueSetter.get.call(this); },
		set(value) { valueSetter.set.call(this, value); sync(); }});
	Object.defineProperty(select, 'selectedIndex', {configurable: true, get() { return indexSetter.get.call(this); },
		set(value) { indexSetter.set.call(this, value); sync(); }});
	select.focus = options => trigger.focus(options);
	const observer = new MutationObserver(records => {
		if (records.some(record => record.type !== 'attributes' || record.target !== select)) built = false;
		const wasOpen = isOpen();
		if (wasOpen && !built) { close(false); }
		sync();
	});
	observer.observe(select, {attributes: true, childList: true, subtree: true, characterData: true,
		attributeFilter: ['disabled', 'hidden', 'style', 'class', 'aria-invalid', 'aria-describedby', 'aria-label', 'required', 'label', 'selected']});
	select.form?.addEventListener('reset', () => setTimeout(sync, 0));

	const api = {trigger, holder, popup, open, close, sync, select};
	enhanced.set(select, api);
	sync();
	return api;
}

document.addEventListener('pointerdown', event => {
	if (openSelect && !openSelect.holder.contains(event.target) && !openSelect.popup.contains(event.target)) openSelect.close(false);
}, true);

let watcher = null;
// Enhance the selects under root now and every select added later.
export function watchSelects(root = document) {
	for (const select of root.querySelectorAll('select')) enhanceSelect(select);
	if (watcher) return;
	watcher = new MutationObserver(records => {
		for (const record of records) {
			for (const node of record.addedNodes) {
				if (!(node instanceof Element)) continue;
				if (node instanceof HTMLSelectElement) enhanceSelect(node);
				else for (const select of node.querySelectorAll('select')) enhanceSelect(select);
			}
		}
	});
	watcher.observe(root.documentElement ?? root, {childList: true, subtree: true});
}
