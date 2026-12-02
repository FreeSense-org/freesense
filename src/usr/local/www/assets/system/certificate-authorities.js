/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > Certificates > Authorities. Import an authority, create an internal root or an intermediate, edit, export and delete.
import {addButton, el, emptyState} from '../shared/ui.js';
import {message} from '../shared/language.js';
import {action, confirm, day, download, formDialog, keyRows, listView, load, send, stateBadge, subjectRows, usageCell} from './certificates-common.js';

const endpoint = '/api/v1/system/certificates/authorities';
const renewPage = '/system/certificates/renew/ca/';
const METHODS = [['existing', 'Import an existing Certificate Authority'], ['internal', 'Create an internal Certificate Authority'],
	['intermediate', 'Create an intermediate Certificate Authority']];

function createDialog(ctx, {data, ops}, opener) {
	const descriptor = ops.createCertificateAuthority;
	const dialog = formDialog(ctx, {title: message('Add Certificate Authority'), descriptor, submit: 'Save', accordionKey: 'ca-create', opener,
		async execute(values) {
			await ctx.api.request(descriptor.path, {method: descriptor.method, command: 'createCertificateAuthority', body: values, signal: ctx.signal});
			ctx.reload('Certificate authority saved.');
		}});
	dialog.extra = {revision: () => data.revision};
	const main = dialog.panel('Authority');
	const method = main.field('method', {kind: 'select', choices: METHODS, value: 'internal'});
	main.field('descr', {});
	main.field('trust', {kind: 'check', label: 'Trust Store', help: 'Add this authority to the operating system trust store.'});
	main.field('randomserial', {kind: 'check', label: 'Randomize Serial', help: 'Use random serial numbers when signing certificates.'});
	const is = value => () => method.input.value === value;
	const existing = dialog.panel('Existing Certificate Authority', {show: is('existing')});
	existing.field('cert', {kind: 'textarea', help: 'Paste a certificate in X.509 PEM format here.'});
	existing.field('key', {kind: 'textarea', help: 'Paste the private key for the certificate (optional, unencrypted PEM). Without it this authority cannot sign.'});
	existing.field('serial', {kind: 'number', value: '1', help: 'The number used for the next certificate this authority signs.'});
	const keys = dialog.panel('Key and lifetime', {show: () => method.input.value !== 'existing'});
	keys.field('caref', {kind: 'select', label: 'Signing Certificate Authority', choices: data.signers.map(item => [item.refid, item.descr]),
		show: is('intermediate')});
	keyRows(keys.field, '', data.options);
	keys.field('lifetime', {kind: 'number', value: '3650', help: 'Days the authority stays valid, at most ' + data.maxDays + '.'});
	const subject = dialog.panel('Subject', {show: () => method.input.value !== 'existing'});
	subjectRows(subject.box, subject.field, '');
	dialog.fields.get('dn_commonname').input.value = 'internal-ca';
	dialog.mount();
	return dialog;
}

function editDialog(ctx, {data, ops}, row, opener) {
	const descriptor = ops.editCertificateAuthority;
	const dialog = formDialog(ctx, {title: message('Edit {name}', {name: row.descr}), descriptor, submit: 'Save', opener,
		async execute(values) {
			await ctx.api.request(descriptor.path, {method: descriptor.method, command: 'editCertificateAuthority', body: values, signal: ctx.signal});
			ctx.reload('Certificate authority saved.');
		}});
	dialog.extra = {revision: () => data.revision, id: () => row.refid};
	const main = dialog.panel('Authority');
	main.field('descr', {value: row.descr});
	main.field('trust', {kind: 'check', value: row.trust, help: 'Add this authority to the operating system trust store.'});
	main.field('randomserial', {kind: 'check', value: row.randomserial, help: 'Use random serial numbers when signing certificates.'});
	if (row.internal) main.field('serial', {kind: 'number', value: String(row.serial)});
	else main.field('key', {kind: 'textarea', help: 'Paste the private key of this authority to let it sign (optional, unencrypted PEM).'});
	dialog.mount();
	return dialog;
}

function exportDialog(ctx, {ops}, row, opener) {
	const descriptor = ops.exportCertificateAuthority;
	const dialog = formDialog(ctx, {title: message('Export {name}', {name: row.descr}), descriptor, submit: 'Download', opener,
		async execute(values) {
			download(await ctx.api.request(descriptor.path, {method: descriptor.method, command: 'exportCertificateAuthority', body: values, signal: ctx.signal}));
		}});
	dialog.extra = {id: () => row.refid};
	const main = dialog.panel('Export');
	main.field('part', {kind: 'select', label: 'Export', choices: [['cert', 'Certificate'], ...(row.internal ? [['key', 'Private key']] : [])], value: 'cert',
		help: 'The private key is unencrypted. Keep the file private.'});
	dialog.mount();
	return dialog;
}

export async function render(ctx) {
	const loaded = await load(ctx, endpoint);
	if (ctx.signal.aborted) return;
	const {data, ops} = loaded;
	const add = kind => ops.createCertificateAuthority ? addButton(message('Add'), event => createDialog(ctx, loaded, event.currentTarget).open(), kind) : null;
	const now = Date.now() / 1000;
	listView(ctx.target, {rows: data.rows, noun: 'authority', nouns: 'authorities', add: add(),
		text: row => [row.descr, row.issuer, row.subject, row.serialNumber].join(' '),
		filters: [{id: 'internal', label: 'Internal', test: row => row.internal}, {id: 'external', label: 'External', test: row => !row.internal},
			{id: 'expired', label: 'Expired', test: row => row.expired}, {id: 'used', label: 'In use', test: row => row.inUse.length > 0}],
		columns: [
			{title: 'Name', cell: row => row.descr},
			{title: 'Internal', cell: row => stateBadge(row.internal ? 'Yes' : 'No', row.internal ? 'pass' : 'neutral')},
			{title: 'Issuer', cell: row => row.issuer},
			{title: 'Certificates', cell: row => String(row.certificates)},
			{title: 'Identity', cell: row => {
				const cell = el('div');
				cell.append(row.subject);
				const valid = el('small', message('Valid until') + ' ' + day(row.validUntil));
				cell.append(valid);
				if (row.expired) cell.append(stateBadge('Expired', 'block'));
				else if (row.validUntil !== null && row.validUntil - now < 30 * 86400) cell.append(stateBadge('Expires soon', 'warn'));
				return cell;
			}},
			{title: 'In Use', cell: row => usageCell(row.inUse)},
		],
		actionsFor: row => {
			const cell = el('span');
			cell.dataset.rowActions = '';
			if (ops.editCertificateAuthority) cell.append(action('edit', message('Edit') + ' ' + row.descr, event => editDialog(ctx, loaded, row, event.currentTarget).open()));
			if (ops.exportCertificateAuthority) cell.append(action('download', message('Export') + ' ' + row.descr, event => exportDialog(ctx, loaded, row, event.currentTarget).open()));
			if (row.internal && ctx.permissions.certificateRenewal) cell.append(action('refresh', message('Renew') + ' ' + row.descr, () => ctx.navigate(renewPage + row.refid)));
			if (ops.removeCertificateAuthority) {
				cell.append(action('delete', message('Delete') + ' ' + row.descr, event => confirm(ctx, {
					title: message('Delete {name}', {name: row.descr}),
					body: message('The authority and its revocation lists are removed. Certificates it signed stay but can no longer be checked here.'),
					verb: message('Delete authority'), opener: event.currentTarget,
					async run() {
						await ctx.api.request(ops.removeCertificateAuthority.path, {method: 'PUT', command: 'removeCertificateAuthority',
							body: {revision: data.revision, id: row.refid}, signal: ctx.signal});
						ctx.reload('Certificate authority deleted.');
					}}), 'danger'));
			}
			return cell;
		},
		empty: emptyState(message('No certificate authorities yet.'), message('Add or import an authority to sign certificates.'), add('secondary')),
	});
}
