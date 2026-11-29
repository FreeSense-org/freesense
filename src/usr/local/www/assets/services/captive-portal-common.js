/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Shared by the Captive Portal pages of Services and Status: the selected zone (kept in the URL), tab links that keep it,
// downloads and the record tabs (MACs, Allowed IP Addresses, Allowed Hostnames).
import {message as t, serverMessage} from '../shared/language.js';
import {recordList} from '../shared/record-list.js';
import {editorDialog, rowCommand, settingsForm} from '../shared/settings-form.js';
import {button, el, emptyState, iconButton, labeled} from '../shared/ui.js';

export const SERVICE = '/services/captive-portal';

/** The 1.2 pages show the zone in their title; its tabs keep the zone selected. */
export function keepZone(group, zone) {
	for (const link of document.querySelectorAll('[data-page-tabs="' + group + '"] a[href]')) {
		const url = new URL(link.href);
		url.searchParams.set('zone', zone);
		link.href = url.pathname + url.search;
	}
}

/** The read model of one tab of the zone in the URL, with the form registry; sends the operator to the zone list without one. */
export async function loadZone(ctx, path) {
	const {api, signal} = ctx;
	const zone = ctx.query.get('zone') ?? '';
	if (!zone) {
		await ctx.navigate(SERVICE);
		return null;
	}
	const [data, registry] = await Promise.all([api.request('/api/v1' + path, {signal, query: new URLSearchParams({zone})}),
		api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return null;
	ctx.setTitle(t('Captive Portal') + ': ' + data.zone);
	keepZone('services-captiveportal', data.zone);
	return {data, operations: registry.operations ?? {}, done: receipt => ctx.reload(serverMessage(receipt.message))};
}

/**
 * The read model of one Status tab: the zone of the URL or the first one, a zone picker, and tabs that keep the choice.
 * Says so when no zone exists.
 */
export async function zoneLoad(ctx, path) {
	const {target: content, api, signal} = ctx;
	const wanted = ctx.query.get('zone') ?? '';
	const [data, registry] = await Promise.all([api.request('/api/v1' + path, {signal, query: wanted ? new URLSearchParams({zone: wanted}) : undefined}),
		api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return null;
	ctx.setTitle(t('Captive Portal'));
	if (!data.zone) {
		content.append(emptyState(t('No captive portal zones yet.'), t('Add a zone under Services > Captive Portal.')));
	} else {
		keepZone('status-captiveportal', data.zone);
		const holder = el('div');
		holder.className = 'mb-5';
		const select = el('select');
		for (const [zone, descr] of Object.entries(data.zones)) select.add(new Option(descr ? zone + ' - ' + descr : zone, zone));
		select.value = data.zone;
		labeled(holder, t('Zone'), select);
		select.addEventListener('change', () => ctx.navigate(location.pathname + '?' + new URLSearchParams({zone: select.value})));
		content.append(holder);
	}
	return {data, operations: registry.operations ?? {}};
}

export function download({filename, content}) {
	const bytes = Uint8Array.from(atob(content), character => character.charCodeAt(0));
	const link = el('a');
	link.href = URL.createObjectURL(new Blob([bytes], {type: 'application/octet-stream'}));
	link.download = filename;
	document.body.append(link);
	link.click();
	link.remove();
	setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

/** The descriptor with translated choice labels. */
export function labelled(descriptor, choiceLabels) {
	return {...descriptor, choiceLabels};
}

export const directions = () => ({both: t('Both'), from: t('From'), to: t('To')});

export function bandwidth(row) {
	if (!row.bw_up && !row.bw_down) return t('No limit');
	return (row.bw_up || '-') + ' / ' + (row.bw_down || '-') + ' Kbit/s';
}

/**
 * One record tab. spec: {path, operations: [create, edit, remove], noun, nouns, empty, name(row), columns, section {title, icon,
 * fields}, defaults, values(row), search(row), choiceLabels, help {field: text}}.
 */
export async function recordTab(ctx, spec) {
	const loaded = await loadZone(ctx, spec.path);
	if (!loaded) return;
	const {data, operations, done} = loaded;
	const {target: content, api, signal} = ctx;
	const [createName, editName, removeName] = spec.operations;
	const zone = data.zone;
	const rows = data.rows.map((row, index) => ({...row, index}));
	const open = (operation, title, values, hidden) => editorDialog({host: content, signal}, body => {
		const descriptor = operations[operation];
		const fields = Object.fromEntries(Object.entries(descriptor.fields).map(([name, field]) =>
			[name, spec.help?.[name] ? {...field, help: spec.help[name]} : field]));
		settingsForm(body, {operation, descriptor: {...descriptor, fields, choiceLabels: spec.choiceLabels?.()}, values, title, submit: t('Save'), api, signal,
			hidden: {zone: () => zone, ...hidden}, saved: done,
			sections: [{...spec.section, fields: Object.keys(descriptor.fields).filter(name => !['zone', 'revision', 'index'].includes(name))}]});
	});
	recordList(content, {
		signal, rows,
		buttons: operations[createName] ? [button(t('Add'), () => open(createName, spec.addTitle, {revision: data.revision, ...spec.defaults}, {}), '')] : [],
		search: t('Search'), noun: spec.noun, nouns: spec.nouns, empty: spec.empty,
		text: spec.search, columns: spec.columns,
		actions: row => {
			const name = spec.name(row);
			const list = [];
			if (operations[editName]) {
				list.push(iconButton('edit', t('Edit {name}', {name}),
					() => open(editName, t('Edit {name}', {name}), {revision: data.revision, ...spec.values(row)}, {index: () => row.index})));
			}
			if (operations[removeName]) {
				list.push(rowCommand({icon: 'delete', label: t('Delete {name}', {name}), command: removeName, descriptor: operations[removeName],
					values: {zone, revision: data.revision, index: row.index}, danger: true, confirmation: t('Delete {name}?', {name}), api, signal, done}));
			}
			return list;
		},
	});
}
