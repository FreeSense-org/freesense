/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > Certificates > Certificates. Import (PEM or PKCS #12), create an internal certificate, a signing request or sign a
// request, complete a request, edit, export, renew and delete. Which panels show depends on the chosen method.
import {addButton, el, emptyState} from '../shared/ui.js';
import {message} from '../shared/language.js';
import {action, confirm, day, download, formDialog, keyRows, listView, load, stateBadge, subjectRows, usageCell} from './certificates-common.js';

const endpoint = '/api/v1/system/certificates/certificates';
const renewPage = '/system/certificates/renew/cert/';
const METHODS = [['import', 'Import an existing Certificate'], ['internal', 'Create an Internal Certificate'],
	['external', 'Create a Certificate Signing Request'], ['sign', 'Sign a Certificate Signing Request']];
const TYPES = [['user', 'User Certificate'], ['server', 'Server Certificate'], ['ca', 'Certificate Authority']];

function createDialog(ctx, {data, ops}, opener) {
	const descriptor = ops.createCertificate;
	const dialog = formDialog(ctx, {title: message('Add Certificate'), descriptor, submit: 'Save', accordionKey: 'certificate-create', opener,
		async execute(values) {
			await ctx.api.request(descriptor.path, {method: descriptor.method, command: 'createCertificate', body: values, signal: ctx.signal});
			ctx.reload('Certificate saved.');
		}});
	dialog.extra = {revision: () => data.revision};
	const main = dialog.panel('Certificate');
	const method = main.field('method', {kind: 'select', choices: METHODS, value: 'internal'});
	main.field('descr', {});
	main.field('autorenew', {kind: 'check', label: 'Auto Renew', help: 'Renew this certificate automatically before it expires.', show: () => method.input.value !== 'external'});
	const is = value => () => method.input.value === value;
	const imported = dialog.panel('Import', {show: is('import')});
	const importType = imported.field('import_type', {kind: 'select', label: 'Certificate Type', choices: [['x509', 'X.509 (PEM)'], ['pkcs12', 'PKCS #12 (PFX)']], value: 'x509'});
	const pem = () => importType.input.value === 'x509';
	imported.field('cert', {kind: 'textarea', help: 'Paste a certificate in X.509 PEM format here.', show: pem});
	imported.field('key', {kind: 'textarea', help: 'Paste the private key (optional, unencrypted PEM).', show: pem});
	imported.field('pkcs12', {kind: 'file', show: () => !pem(), help: 'Select a PKCS #12 certificate store.'});
	imported.field('pkcs12_pass', {kind: 'password', show: () => !pem()});
	imported.field('pkcs12_intermediate', {kind: 'check', label: 'Intermediates', help: 'Import any intermediate authorities found in the file.', show: () => !pem()});
	const issuer = dialog.panel('Issuer and key', {show: is('internal')});
	issuer.field('caref', {kind: 'select', label: 'Certificate authority', choices: data.signers.map(item => [item.refid, item.descr])});
	keyRows(issuer.field, '', data.options);
	issuer.field('lifetime', {kind: 'number', value: '398', help: 'Days the certificate stays valid, at most ' + data.maxDays + '.'});
	const requestKey = dialog.panel('Key', {show: is('external')});
	keyRows(requestKey.field, 'csr_', data.options);
	const subject = dialog.panel('Subject', {show: is('internal')});
	subjectRows(subject.box, subject.field, '');
	const requestSubject = dialog.panel('Subject', {show: is('external')});
	subjectRows(requestSubject.box, requestSubject.field, 'csr_');
	const sign = dialog.panel('Sign request', {show: is('sign')});
	sign.field('catosignwith', {kind: 'select', label: 'CA to sign with', choices: data.signers.map(item => [item.refid, item.descr])});
	const pending = sign.field('csrtosign', {kind: 'select', label: 'CSR to sign',
		choices: [['new', 'Paste a new request'], ...data.pending.map(item => [item.refid, item.descr])], value: 'new'});
	const pasted = () => pending.input.value === 'new';
	sign.field('csrpaste', {kind: 'textarea', help: 'Paste a certificate signing request in X.509 PEM format here.', show: pasted});
	sign.field('keypaste', {kind: 'textarea', help: 'Optionally paste the matching private key to keep it with the certificate.', show: pasted});
	sign.field('csrsign_lifetime', {kind: 'number', value: '398', help: 'Days the signed certificate stays valid.'});
	sign.field('csrsign_digest_alg', {kind: 'select', choices: data.options.digests.map(value => [value, value.toUpperCase().replace('SHA', 'SHA-')]), value: 'sha256'});
	const attributes = dialog.panel('Attributes', {show: () => method.input.value !== 'import'});
	attributes.field('type', {kind: 'select', label: 'Certificate Type', choices: TYPES, value: 'user',
		help: 'A server certificate always carries a name; one is taken from the common name when none is given.'});
	dialog.names(attributes.box, 'altnames', data.options.altNameTypes);
	dialog.mount();
	dialog.fields.get('dn_commonname').input.value = '';
	return dialog;
}

function editDialog(ctx, {data, ops}, row, opener) {
	const descriptor = ops.editCertificate;
	const dialog = formDialog(ctx, {title: message('Edit {name}', {name: row.descr}), descriptor, submit: 'Save', opener,
		async execute(values) {
			await ctx.api.request(descriptor.path, {method: descriptor.method, command: 'editCertificate', body: values, signal: ctx.signal});
			ctx.reload('Certificate saved.');
		}});
	dialog.extra = {revision: () => data.revision, id: () => row.refid};
	const main = dialog.panel('Certificate');
	main.field('descr', {value: row.descr});
	if (!row.pending) main.field('autorenew', {kind: 'check', value: row.autorenew, label: 'Auto Renew', help: 'Renew this certificate automatically before it expires.'});
	const replace = dialog.panel('Replace', {show: () => !row.pending});
	replace.field('cert', {kind: 'textarea', help: 'Paste a new certificate to replace this one (optional).'});
	replace.field('key', {kind: 'textarea', help: 'Paste a new private key (optional, unencrypted PEM).'});
	dialog.mount();
	return dialog;
}

function completeDialog(ctx, {data, ops}, row, opener) {
	const descriptor = ops.completeCertificateRequest;
	const dialog = formDialog(ctx, {title: message('Complete request {name}', {name: row.descr}), descriptor, submit: 'Update', opener,
		async execute(values) {
			await ctx.api.request(descriptor.path, {method: descriptor.method, command: 'completeCertificateRequest', body: values, signal: ctx.signal});
			ctx.reload('Certificate request completed.');
		}});
	dialog.extra = {revision: () => data.revision, id: () => row.refid};
	const main = dialog.panel('Signing request');
	main.field('descr', {value: row.descr});
	main.field('cert', {kind: 'textarea', help: 'Paste the certificate the authority returned for this request.'});
	dialog.mount();
	return dialog;
}

function exportDialog(ctx, {ops}, row, opener) {
	const descriptor = ops.exportCertificate;
	const dialog = formDialog(ctx, {title: message('Export {name}', {name: row.descr}), descriptor, submit: 'Download', opener,
		async execute(values) {
			download(await ctx.api.request(descriptor.path, {method: descriptor.method, command: 'exportCertificate', body: values, signal: ctx.signal}));
		}});
	dialog.extra = {id: () => row.refid};
	const choices = row.pending ? [['csr', 'Signing request'], ['key', 'Private key']] : [
		['cert', 'Certificate'], ...(row.hasKey ? [['key', 'Private key'], ['p12', 'PKCS #12 archive']] : [])];
	const main = dialog.panel('Export');
	const part = main.field('part', {kind: 'select', label: 'Export', choices, value: choices[0][0], help: 'A private key is exported unencrypted. Keep the file private.'});
	main.field('exportpass', {kind: 'password', label: 'Export Password', show: () => part.input.value === 'p12', help: 'Protects the PKCS #12 archive. It is not stored.'});
	dialog.mount();
	return dialog;
}

export async function render(ctx) {
	const loaded = await load(ctx, endpoint);
	if (ctx.signal.aborted) return;
	const {data, ops} = loaded;
	const add = kind => ops.createCertificate ? addButton(message('Add'), event => createDialog(ctx, loaded, event.currentTarget).open(), kind) : null;
	const now = Date.now() / 1000;
	listView(ctx.target, {rows: data.rows, noun: 'certificate', add: add(),
		text: row => [row.descr, row.issuer, row.subject, row.serialNumber, ...row.altNames].join(' '),
		filters: [{id: 'pending', label: 'Pending', test: row => row.pending}, {id: 'expired', label: 'Expired', test: row => row.expired},
			{id: 'soon', label: 'Expiring', test: row => !row.expired && row.validUntil !== null && row.validUntil - now < 30 * 86400},
			{id: 'revoked', label: 'Revoked', test: row => row.revoked}, {id: 'used', label: 'In use', test: row => row.inUse.length > 0}],
		columns: [
			{title: 'Name', cell: row => {
				const cell = el('div');
				cell.append(row.descr);
				if (row.pending) cell.append(stateBadge('Request pending', 'info'));
				if (row.revoked) cell.append(stateBadge('Revoked', 'block'));
				if (row.autorenew) cell.append(stateBadge('Auto renew', 'neutral'));
				return cell;
			}},
			{title: 'Issuer', cell: row => row.issuer},
			{title: 'Identity', cell: row => {
				const cell = el('div');
				cell.append(row.subject);
				if (row.altNames.length) cell.append(el('small', row.altNames.join(', ')));
				if (row.validUntil !== null) cell.append(el('small', message('Valid until') + ' ' + day(row.validUntil)));
				if (row.expired) cell.append(stateBadge('Expired', 'block'));
				return cell;
			}},
			{title: 'Usage', cell: row => row.purpose === 'server' ? message('Server certificate') : row.purpose === 'ca' ? message(
				'Authority') : row.purpose ? message('User certificate') : ''},
			{title: 'In Use', cell: row => usageCell(row.inUse)},
		],
		actionsFor: row => {
			const cell = el('span');
			cell.dataset.rowActions = '';
			if (ops.editCertificate) cell.append(action('edit', message('Edit') + ' ' + row.descr, event => editDialog(ctx, loaded, row, event.currentTarget).open()));
			if (row.pending && ops.completeCertificateRequest) {
				cell.append(action('upload', message('Complete request') + ' ' + row.descr, event => completeDialog(ctx, loaded, row, event.currentTarget).open()));
			}
			if (ops.exportCertificate) cell.append(action('download', message('Export') + ' ' + row.descr, event => exportDialog(ctx, loaded, row, event.currentTarget).open()));
			if (!row.pending && row.hasKey && ctx.permissions.certificateRenewal) cell.append(
				action('refresh', message('Renew') + ' ' + row.descr, () => ctx.navigate(renewPage + row.refid)));
			if (ops.removeCertificate) {
				cell.append(action('delete', message('Delete') + ' ' + row.descr, event => confirm(ctx, {
					title: message('Delete {name}', {name: row.descr}),
					body: message('The certificate and its private key are removed from this system.'),
					verb: message('Delete certificate'), opener: event.currentTarget,
					async run() {
						await ctx.api.request(ops.removeCertificate.path, {method: 'PUT', command: 'removeCertificate', body: {revision: data.revision, id: row.refid}, signal: ctx.signal});
						ctx.reload('Certificate deleted.');
					}}), 'danger'));
			}
			return cell;
		},
		empty: emptyState(message('No certificates yet.'), message('Import a certificate or create one with an internal authority.'), add('secondary')),
	});
}
