/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > Certificates > Renew. Everything that can be renewed, soonest expiry first. A renewal opens a review (subject, serial,
// issuer and what a strict security renewal would change) and a form with Reuse Key, Reuse Serial and Strict Security.
import {el, emptyState} from '../shared/ui.js';
import {message} from '../shared/language.js';
import {facts, table} from '../shared/page-parts.js';
import {action, day, formDialog, listView, load, stateBadge} from './certificates-common.js';

const page = '/system/certificates/renew';
const endpoint = '/api/v1' + page;

async function renewDialog(ctx, {data, ops}, type, refid, descr, opener) {
	const descriptor = ops.renewCertificate;
	const plan = await ctx.api.request(endpoint + '/' + type + '/' + refid, {signal: ctx.signal});
	if (ctx.signal.aborted) return null;
	const dialog = formDialog(ctx, {title: message('Renew or Reissue: {name}', {name: descr}), descriptor, submit: 'Renew/Reissue', opener,
		async execute(values) {
			await ctx.api.request(descriptor.path, {method: descriptor.method, command: 'renewCertificate', body: values, signal: ctx.signal});
			ctx.navigate(page, 'Renewed.');
		}});
	dialog.extra = {revision: () => plan.revision, type: () => type, refid: () => refid};
	const review = dialog.panel('Review');
	review.box.append(facts([[message('Subject'), plan.subject], [message('Serial'), plan.serial], [message('Subject Key ID'), plan.subjectKeyId],
		[message('Certificate Type'), message(plan.purpose === 'server' ? 'Server certificate' : plan.purpose === 'ca' ? 'Authority' : 'User certificate')],
		[message('Issued By'), plan.issuer]]));
	review.box.append(table([message('Property'), message('Current Value'), message('Secure Value'), message('Would Change')],
		plan.rows.map(row => [message(row.property), row.current, row.secure, message(row.changes ? 'Yes' : 'No')])));
	if (!plan.canRenew) {
		review.box.append(el('p', message(plan.reason)));
		dialog.form.querySelector('[type=submit]').hidden = true;
	}
	const options = dialog.panel('Options', {show: () => plan.canRenew});
	options.field('reusekey', {kind: 'check', value: true, help: 'Keep the existing key. Uncheck to generate a new one.'});
	options.field('reuseserial', {kind: 'check', help: 'Keep the existing serial number.'});
	options.field('strictsecurity', {kind: 'check', help: 'Raise a weak digest, short key or long lifetime to the secure value. This can override Reuse Key.'});
	dialog.mount();
	return dialog;
}

export async function render(ctx) {
	const loaded = await load(ctx, endpoint);
	if (ctx.signal.aborted) return;
	const {data, ops} = loaded;
	const now = Date.now() / 1000;
	const target = location.pathname.slice(page.length).match(/^\/(ca|cert)\/([a-f0-9]{13})$/);
	const open = async (type, row, opener) => {
		const dialog = await renewDialog(ctx, loaded, type, row.refid, row.descr, opener);
		if (dialog) {
			dialog.modal.whenClosed(() => { if (location.pathname !== page && !ctx.signal.aborted) history.replaceState(null, '', page); });
			dialog.open();
		}
	};
	listView(ctx.target, {rows: data.rows, noun: 'entry', nouns: 'entries', add: null,
		text: row => [row.descr, row.issuer, row.type].join(' '),
		filters: [{id: 'ca', label: 'Authorities', test: row => row.type === 'ca'}, {id: 'cert', label: 'Certificates', test: row => row.type === 'cert'},
			{id: 'expired', label: 'Expired', test: row => row.expired}],
		columns: [
			{title: 'Type', cell: row => message(row.type === 'ca' ? 'Authority' : 'Certificate')},
			{title: 'Name', cell: row => row.descr},
			{title: 'Issuer', cell: row => row.issuer},
			{title: 'Valid until', cell: row => {
				const cell = el('span');
				cell.append(day(row.validUntil));
				if (row.expired) cell.append(stateBadge('Expired', 'block'));
				else if (row.validUntil !== null && row.validUntil - now < 30 * 86400) cell.append(stateBadge('Expires soon', 'warn'));
				return cell;
			}},
		],
		actionsFor: row => {
			const cell = el('span');
			cell.dataset.rowActions = '';
			if (ops.renewCertificate && row.renewable) cell.append(action('refresh', message('Renew') + ' ' + row.descr, event => open(row.type, row, event.currentTarget)));
			return cell;
		},
		empty: emptyState(message('Nothing to renew.'), message('Authorities and certificates appear here once they exist.')),
	});
	if (target && ops.renewCertificate) {
		const row = data.rows.find(item => item.type === target[1] && item.refid === target[2]);
		if (row) await open(row.type, row, null);
	}
}
