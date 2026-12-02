/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > Certificates > Revocation. One row per revocation list (and per authority that has none yet); create or import a list,
// revoke certificates or serial numbers with a reason, reinstate them, export and delete.
import {addButton, el, emptyState} from '../shared/ui.js';
import {message} from '../shared/language.js';
import {table} from '../shared/page-parts.js';
import {action, confirm, day, download, formDialog, listView, load, send, stateBadge, usageCell} from './certificates-common.js';

const endpoint = '/api/v1/system/certificates/revocation';

function createDialog(ctx, {data, ops}, authority, opener) {
	const descriptor = ops.createCertificateRevocationList;
	const dialog = formDialog(ctx, {title: message('Create Revocation List'), descriptor, submit: 'Save', opener,
		async execute(values) {
			await ctx.api.request(descriptor.path, {method: descriptor.method, command: 'createCertificateRevocationList', body: values, signal: ctx.signal});
			ctx.reload('Revocation list saved.');
		}});
	dialog.extra = {revision: () => data.revision};
	const main = dialog.panel('Revocation list');
	main.field('caref', {kind: 'select', label: 'Certificate Authority', choices: data.rows.map(row => [row.refid, row.descr]), value: authority?.refid ?? data.rows[0]?.refid});
	const method = main.field('method', {kind: 'select', choices: [
		['internal', 'Create an internal Certificate Revocation List'], ['existing', 'Import an existing Certificate Revocation List']],
		value: 'internal'});
	main.field('descr', {});
	const internal = () => method.input.value === 'internal';
	main.field('lifetime', {kind: 'number', value: '365', show: internal, help: 'Days the list stays valid, at most ' + data.maxDays + '.'});
	main.field('serial', {kind: 'number', value: '1', show: internal, help: 'The number of the first list this authority publishes.'});
	main.field('crltext', {kind: 'textarea', help: 'Paste a certificate revocation list in X.509 CRL (PEM) format here.', show: () => !internal()});
	dialog.mount();
	return dialog;
}

function editDialog(ctx, {data, ops}, list, opener) {
	const descriptor = ops.editCertificateRevocationList;
	const dialog = formDialog(ctx, {title: message('Edit {name}', {name: list.descr}), descriptor, submit: 'Save', opener,
		async execute(values) {
			await ctx.api.request(descriptor.path, {method: descriptor.method, command: 'editCertificateRevocationList', body: values, signal: ctx.signal});
			ctx.reload('Revocation list saved.');
		}});
	dialog.extra = {revision: () => data.revision, id: () => list.refid};
	const main = dialog.panel('Revocation list');
	main.field('descr', {value: list.descr});
	if (list.method === 'internal') {
		main.field('lifetime', {kind: 'number', value: String(list.lifetime), label: 'CRL Lifetime (Days)'});
		main.field('serial', {kind: 'number', value: String(list.serial), label: 'CRL Serial'});
	} else main.field('crltext', {kind: 'textarea', help: 'Paste a new list to replace this one (optional).'});
	dialog.mount();
	return dialog;
}

/** The revoked entries of one internal list, with the form that adds more. */
function revokedDialog(ctx, {data, ops}, authority, list, opener) {
	const descriptor = ops.revokeCertificates;
	const dialog = formDialog(ctx, {title: message('Revoked certificates in {name}', {name: list.descr}), descriptor, submit: 'Add', opener,
		async execute(values) {
			await ctx.api.request(descriptor.path, {method: descriptor.method, command: 'revokeCertificates', body: values, signal: ctx.signal});
			ctx.reload('Certificates revoked.');
		}});
	dialog.extra = {revision: () => data.revision, id: () => list.refid};
	const reasons = Object.fromEntries(data.reasons.map(item => [item.value, item.label]));
	const current = dialog.panel('Revoked');
	if (list.revoked.length === 0) current.box.append(emptyState(message('No certificates are revoked.')));
	else {
		const reinstate = ops.reinstateCertificate;
		current.box.append(table([message('Serial'), message('Certificate Name'), message('Revocation Reason'), message('Revoked At'), message('Actions')],
			list.revoked.map(entry => [entry.serial, entry.descr, message(reasons[String(entry.reason)] ?? 'Unspecified'), day(entry.time),
				reinstate ? action('delete', message('Reinstate') + ' ' + (entry.descr || entry.serial), async () => {
					if (await send(ctx, reinstate, 'reinstateCertificate', {revision: data.revision, id: list.refid, serial: entry.serial})) ctx.reload('Certificate reinstated.');
				}) : '']), {sortable: [0, 1]}));
	}
	if (ops.revokeCertificates) {
		const form = dialog.panel('Revoke Certificates');
		form.field('crlreason', {kind: 'select', label: 'Reason', choices: data.reasons.map(item => [item.value, item.label]), value: '-1'});
		const picker = form.field('certref', {kind: 'select', label: 'Revoke Certificates',
			choices: [['', message('None')], ...authority.candidates.map(item => [item.refid, item.descr + ' (' + item.serial + ')'])]});
		picker.input.multiple = true;
		picker.input.size = Math.min(6, Math.max(2, authority.candidates.length + 1));
		picker.read = () => [...picker.input.selectedOptions].map(option => option.value).filter(Boolean);
		form.field('revokeserial', {help: 'Decimal serial numbers separated by spaces.'});
	}
	dialog.mount();
	return dialog;
}

export async function render(ctx) {
	const loaded = await load(ctx, endpoint);
	if (ctx.signal.aborted) return;
	const {data, ops} = loaded;
	const lines = [];
	for (const authority of data.rows) {
		if (authority.crls.length === 0) lines.push({authority, list: null, id: authority.refid});
		for (const list of authority.crls) lines.push({authority, list, id: list.refid});
	}
	const add = ops.createCertificateRevocationList && data.rows.length ? addButton(message('Add'), event => createDialog(ctx, loaded, null, event.currentTarget).open()) : null;
	listView(ctx.target, {rows: lines, noun: 'revocation list', add,
		text: line => [line.authority.descr, line.list?.descr ?? '', ...(line.list?.revoked.map(entry => entry.descr) ?? [])].join(' '),
		filters: [{id: 'internal', label: 'Internal', test: line => line.list?.method === 'internal'}, {
			id: 'imported', label: 'Imported', test: line => line.list?.method === 'existing'},
			{id: 'empty', label: 'No list yet', test: line => line.list === null}],
		columns: [
			{title: 'Authority', cell: line => line.authority.descr},
			{title: 'Name', cell: line => line.list?.descr ?? message('No revocation list yet')},
			{title: 'Internal', cell: line => line.list === null ? '' : stateBadge(
				line.list.method === 'internal' ? 'Yes' : 'Imported', line.list.method === 'internal' ? 'pass' : 'neutral')},
			{title: 'Certificates', cell: line => line.list === null ? '' : String(line.list.revoked.length)},
			{title: 'In Use', cell: line => usageCell(line.list?.inUse ?? [])},
		],
		actionsFor: line => {
			const cell = el('span');
			cell.dataset.rowActions = '';
			const list = line.list;
			if (list === null) {
				if (ops.createCertificateRevocationList) cell.append(action(
					'add', message('Add revocation list for') + ' ' + line.authority.descr,
					event => createDialog(ctx, loaded, line.authority, event.currentTarget).open()));
				return cell;
			}
			if (list.method === 'internal' && ops.revokeCertificates) cell.append(
				action('key', message('Revoked certificates in') + ' ' + list.descr,
				event => revokedDialog(ctx, loaded, line.authority, list, event.currentTarget).open()));
			if (ops.editCertificateRevocationList) cell.append(action('edit', message('Edit') + ' ' + list.descr, event => editDialog(ctx, loaded, list, event.currentTarget).open()));
			if (ops.exportCertificateRevocationList) {
				cell.append(action('download', message('Export') + ' ' + list.descr, async () => {
					const file = await send(ctx, ops.exportCertificateRevocationList, 'exportCertificateRevocationList', {id: list.refid});
					if (file) download(file);
				}));
			}
			if (ops.removeCertificateRevocationList) {
				cell.append(action('delete', message('Delete') + ' ' + list.descr, event => confirm(ctx, {
					title: message('Delete {name}', {name: list.descr}),
					body: message('The list is removed. Clients that fetch it will no longer see these revocations.'),
					verb: message('Delete list'), opener: event.currentTarget,
					async run() {
						await ctx.api.request(ops.removeCertificateRevocationList.path, {method: 'PUT', command: 'removeCertificateRevocationList',
							body: {revision: data.revision, id: list.refid}, signal: ctx.signal});
						ctx.reload('Revocation list deleted.');
					}}), 'danger'));
			}
			return cell;
		},
		empty: emptyState(message('No certificate authorities yet.'), message('Create an authority first; its revocation lists appear here.')),
	});
}
