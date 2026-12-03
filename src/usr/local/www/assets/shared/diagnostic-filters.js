/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {elementText, formatNumber, message} from './language.js';
import {registerForm, showErrors} from './commands.js';
import {theme, style, control, toSwitch, iconifyAction} from './ui.js';

// Pages build plain markup (el('input'), node('button', ...)). watch() gives every control that appears in the page its
// roles from shared/ui.js, so a page that forgot a builder still looks like the rest. It never names a class itself.
// Apply a space separated class list: names of interface roles become roles, anything else stays a page class
// ('secondary' and 'danger' stay as markers that adoption turns into the button role).
export function classes(node, names) {
	for (const name of String(names ?? '').split(/\s+/).filter(Boolean)) {
		if (Object.hasOwn(theme, name)) style(node, name);
		else node.classList.add(name);
	}
	return node;
}

// The scrolling frame every table sits in.
export function tableFrame() {
	const frame = style(document.createElement('div'), 'tableWrap');
	frame.dataset.tableWrap = '';
	return frame;
}

function adoptNode(node) {
	if (node.closest?.('[data-unstyled]')) return;
	switch (node.localName) {
		case 'input': case 'select': case 'textarea':
			if (node.type !== 'hidden') control(node);
			break;
		case 'button': {
			if (node.matches('.btn, .btn-solid, .btn-outline, .fs-icon-btn, .fs-select-trigger')) break;
			const kind = node.classList.contains('danger') ? 'danger' : node.classList.contains('secondary') ? 'secondary' : '';
			style(node, kind ? 'button.' + kind : 'button');
			break;
		}
		case 'table':
			style(node, 'table');
			break;
		case 'nav':
			if (node.dataset.tabs !== undefined) style(node, 'tabs');
			break;
		case 'a':
			if (node.closest('[data-tabs]')) style(node, 'tab');
			break;
		case 'p':
			if (node.classList.contains('error')) style(node, 'error');
			break;
	}
}

export function adopt(root) {
	if (root.nodeType !== 1) return;
	adoptNode(root);
	for (const node of root.querySelectorAll('input, select, textarea, button, table, p.error, nav[data-tabs], [data-tabs] a')) adoptNode(node);
	// Text actions get their icon (once the page has put its text in: the next frame).
	queueMicrotask(() => { for (const node of [root, ...root.querySelectorAll('button, td a, a.btn-solid, a.btn-outline, a.btn, a[data-page]')]) if (node.matches?.('button, a')) iconifyAction(node); });
}

export function watch(root = document.body) {
	const observer = new MutationObserver(records => {
		for (const record of records) for (const node of record.addedNodes) adopt(node);
	});
	observer.observe(root, {childList: true, subtree: true});
	adopt(root);
	return observer;
}

export function node(tag, text, className) {
	const item = document.createElement(tag);
	if (text !== undefined) item.textContent = elementText(tag, text);
	if (className) classes(item, className);
	return item;
}

export function sortableHeaders(table, columns, sort, redraw) {
	const headers = table.querySelectorAll("thead th");
	function update() {
		columns.forEach(([key], index) => {
			if (key === sort.key) headers[index].setAttribute('aria-sort', sort.direction === 1 ? 'ascending' : 'descending');
			else headers[index].removeAttribute('aria-sort');
		});
	}
	columns.forEach(([key, title], index) => {
		const button = node('button', title, 'route-sort');
		button.type = 'button';
		button.addEventListener('click', () => {
			sort.direction = sort.key === key ? -sort.direction : 1;
			sort.key = key;
			redraw();
			update();
		});
		headers[index].replaceChildren(button);
	});
	update();
}

function number(value) {
	return /^(0|[1-9][0-9]*)$/.test(value) ? Number(value) : NaN;
}

export async function diagnosticPage(content, api, signal, options, render) {
	const registry = await api.request('/api/v1/forms', {signal});
	if (signal.aborted) return;
	const descriptor = registry.reads?.[options.key];
	if (!descriptor) throw new Error('The diagnostic filters are unavailable.');
	const devices = new Map(Object.entries(descriptor.interfaces).map(([role, device]) => [device, role.toUpperCase() + ' (' + device + ')']));
	const initial = new URLSearchParams(location.search);
	const summary = node('div'), results = node('section'), progress = node('p');
	progress.setAttribute('role', 'status');
	const form = node('form'), fields = node('fieldset'), controls = {};
	form.dataset.diagnosticFilters = options.key; fields.disabled = true; fields.dataset.unlock = '';
	fields.append(node('legend', message(options.legend)));
	const advanced = options.advanced && node('details');
	const advancedFields = advanced && node('div');
	if (advanced) {
		advanced.dataset.diagnosticAdvanced = '';
		advanced.dataset.settingsSection = '';
		advanced.append(node('summary', message('Advanced filters')), advancedFields);
		advanced.open = options.expandAdvanced === true || Object.keys(options.advanced).some(name => initial.has(name));
	}
	const computed = {};
	for (const [name, label] of Object.entries({...options.labels, ...options.advanced})) {
		const spec = descriptor.fields[name], box = node('div'), id = options.key + '-' + name;
		const preset = options.rowLimits?.count === name ? descriptor.rowLimits : null;
		const input = spec.type === 'enum' || preset ? node('select') : node('input');
		let value = initial.get(name) ?? spec.default ?? '';
		if (spec.type === 'enum') {
			for (const choice of spec.choices) {
				const text = name === 'interface'
					? (choice === 'all' ? 'All interfaces' : choice === 'floating' ? 'Floating' : devices.get(descriptor.interfaces[choice]))
					: choice === 'all' ? 'All' : name === 'protocol' ? choice.toUpperCase() : name === 'direction' ? (
						choice === 'in' ? 'Inbound' : 'Outbound') : choice[0].toUpperCase() + choice.slice(1);
				input.add(new Option(message(options.choiceLabels?.[name]?.[choice] ?? text), choice));
			}
			if (value && !spec.choices.includes(value)) input.add(new Option(value, value));
		}
		if (preset) {
			const all = options.rowLimits.all;
			if (initial.get(all) === 'true') value = 'all';
			for (const count of preset.presets) input.add(new Option(message('{count} rows',{count}),count));
			input.add(new Option(message('All rows (up to {limit})',{limit: formatNumber(preset.allLimit)}),'all'));
			if (![...input.options].some(option => option.value === String(value))) input.add(new Option(value,value));
			input.dataset.computed = name;
			computed[name] = () => input.value === 'all' ? undefined : number(input.value);
			computed[all] = () => input.value === 'all';
		} else if (spec.type === 'boolean') {
			input.type = 'checkbox'; toSwitch(input); input.checked = value === true || value === 'true'; input.dataset.computed = name;
			computed[name] = () => input.checked;
		} else if (spec.type === 'integer') {
			input.inputMode = 'numeric'; input.dataset.computed = name;
			computed[name] = () => input.value === '' ? undefined : number(input.value);
		} else input.name = name;
		input.id = id; input.value = value === '' && name === 'interface' ? 'all' : value;
		const title = node('label', message(label)); title.htmlFor = id;
		const error = node('small', '', 'error'); error.id = id + '-error'; error.dataset.errorFor = name;
		input.setAttribute('aria-describedby', error.id); controls[name] = input;
		box.append(title, input, error);
		if (options.suggestions?.[name]) {
			const list=node('datalist'); list.id=id+'-choices'; input.setAttribute('list',list.id); box.append(list);
		}
		(Object.hasOwn(options.advanced ?? {}, name) ? advancedFields : fields).append(box);
	}
	const apply = node('button', 'Filter'); apply.type = 'submit'; apply.disabled = true; fields.append(apply);
	const error = node('p', '', 'error'); error.dataset.formError = ''; error.setAttribute('role', 'alert');
	if (advanced) fields.append(advanced);
	form.append(fields, error);
	content.append(summary, form, progress, results);
	let selected = initial;
	let active;
	let timer;
	let paused = false;
	const pause = options.followInterval && node('button', 'Pause live updates');
	function stopAutomatic() {
		clearTimeout(timer);
		if (active?.automatic) active.controller.abort();
	}
	function setPaused(value) {
		paused = value;
		pause.textContent = message(value ? 'Resume live updates' : 'Pause live updates');
	}
	function schedule(delay) {
		clearTimeout(timer);
		if (!pause || paused || document.hidden || signal.aborted || (active && !active.controller.signal.aborted)) return;
		timer = setTimeout(() => load(selected, false, true).catch(failure => showErrors(form, failure)), delay);
	}
	if (pause) {
		pause.type = 'button';
		content.insertBefore(pause, progress);
		pause.addEventListener('click', () => {
			stopAutomatic();
			setPaused(!paused);
			if (!paused) schedule(0);
		}, {signal});
		document.addEventListener('visibilitychange', () => {
			stopAutomatic();
			if (!document.hidden) schedule(0);
		}, {signal});
		signal.addEventListener('abort', stopAutomatic, {once: true});
	}
	async function load(query, updateUrl, automatic = false) {
		clearTimeout(timer);
		active?.controller.abort();
		const controller = new AbortController();
		active = {controller, automatic};
		const requestSignal = AbortSignal.any([signal, controller.signal]);
		if (!automatic) progress.textContent = message(options.loading);
		try {
			const readQuery = new URLSearchParams(query);
			for (const [name,value] of Object.entries(options.requestFields ?? {})) readQuery.set(name,value);
			const result = await api.request(descriptor.path, {query: readQuery, signal: requestSignal});
			if (requestSignal.aborted) return;
			selected = query;
			render(result, devices, summary, results, progress, query, registry, reload);
			if (updateUrl) {
				const target = options.page + (query.size ? '?' + query : '');
				if (location.pathname + location.search !== target) history.pushState(null, '', target);
			}
			if (automatic) error.textContent = '';
		} catch (failure) {
			if (requestSignal.aborted) return;
			summary.replaceChildren(); results.replaceChildren(); progress.textContent = '';
			if (pause) setPaused(true);
			throw failure;
		} finally {
			if (active?.controller === controller) {
				active = undefined;
				if (!requestSignal.aborted) schedule(options.followInterval);
			}
		}
	}
	/** Re-run the current filters after a change made on the page, for example a removed row. */
	const reload = () => load(selected, false).catch(failure => { if (!signal.aborted) showErrors(form, failure); });
	const included = {};
	for (const [name, spec] of Object.entries(descriptor.fields)) {
		if (spec.type === 'string' && !spec.required) included[name] = () => controls[name].value !== '';
	}
	registerForm(form, {descriptor, signal, included, computed, async execute(values) {
		const query = new URLSearchParams();
		for (const [name, value] of Object.entries(values)) {
			if (value !== descriptor.fields[name].default) query.set(name, String(value));
		}
		await load(query, true);
	}});
	try {
		try { decodeURIComponent(location.search); }
		catch { throw new Error('Use valid URL encoding for the diagnostic filters.'); }
		await load(initial, false);
	}
	catch (failure) { if (!signal.aborted) showErrors(form, failure); }
}
