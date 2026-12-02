/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > IPsec > SADs (pinned status_ipsec_sad.php): the kernel security associations from setkey, with search, paging and
// the pinned per-row delete.
import {registerForm} from '../shared/commands.js';
import {table} from '../shared/page-parts.js';
import {asIconButton, countLabel, el, emptyState, errorOutput, labeled, pager, rowActions, toolbar, toolbarFill} from '../shared/ui.js';
import {message} from '../shared/language.js';
import {bytes, endpoint} from './ipsec.js';

export const PAGE_SIZE = 50;

/** A searchable, paged table over loaded rows; search and page stay in the URL. Shared by SADs and SPDs. */
export function pagedTable(ctx, rows, headers, toRow, empty) {
	const params = new URLSearchParams(location.search);
	const bar = toolbar();
	const search = labeled(bar, message('Search'), el('input'));
	search.type = 'search';
	search.value = params.get('q') ?? '';
	const count = countLabel('entry', 'entries');
	bar.append(toolbarFill(), count);
	const results = el('section');
	ctx.target.append(bar, results);
	let page = Math.max(1, Number(params.get('page')) || 1);
	const display = () => {
		const term = search.value.toLowerCase().trim();
		const matched = rows.filter(row => !term || Object.values(row).some(v => String(v).toLowerCase().includes(term)));
		const last = Math.max(1, Math.ceil(matched.length / PAGE_SIZE));
		page = Math.min(page, last);
		const keep = new URLSearchParams(location.search);
		if (term) keep.set('q', term); else keep.delete('q');
		if (page > 1) keep.set('page', String(page)); else keep.delete('page');
		history.replaceState(history.state, '', location.pathname + (keep.size ? '?' + keep : ''));
		results.replaceChildren(matched.length ? table(headers, matched.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE).map(toRow), {sortable: [0, 1]}) : emptyState(empty));
		if (last > 1) results.append(pager(page, last, next => { page = next; display(); }));
		count.update(matched.length);
	};
	search.addEventListener('input', () => { page = 1; display(); }, {signal: ctx.signal});
	display();
}

function deleteForm(row, descriptor, api, signal, reload) {
	const form = el('form');
	const submit = el('button', message('Delete'));
	submit.type = 'submit';
	submit.setAttribute('aria-label', message('Delete SA {spi}', {spi: '0x' + row.spi}));
	asIconButton(submit, 'delete', 'danger');
	form.append(submit, errorOutput('spi'), errorOutput());
	registerForm(form, {descriptor, signal, computed: {src: () => row.src, dst: () => row.dst, proto: () => row.proto, spi: () => '0x' + row.spi},
		confirmation: () => message('Delete the security association 0x{spi} ({src} → {dst})?', {spi: row.spi, src: row.src, dst: row.dst}),
		async execute(body) {
			const receipt = await api.request(descriptor.path, {method: descriptor.method, command: 'deleteIpsecSa', body, signal});
			if (!signal.aborted) reload(receipt.message);
		}});
	return form;
}

export async function render(ctx) {
	const [data, registry] = await Promise.all([ctx.api.request(endpoint + '/sad', {signal: ctx.signal}), ctx.api.request('/api/v1/forms', {signal: ctx.signal})]);
	if (ctx.signal.aborted) return;
	const remove = registry.operations?.deleteIpsecSa;
	const reload = text => ctx.reload(message(text));
	pagedTable(ctx, data.rows, ['Source', 'Destination', 'Protocol', 'SPI', 'Encryption', 'Authentication', 'Data', 'Actions'],
		row => {
			const actions = rowActions();
			if (remove && row.spi && ['esp', 'ah', 'ipcomp', 'esp-udp'].includes(row.proto)) actions.append(deleteForm(row, remove, ctx.api, ctx.signal, reload));
			return [row.src, row.dst, (row.proto ?? '').toUpperCase(), row.spi ?? '', row.ealgo ?? '', row.aalgo ?? '', row.data ? bytes(row.data) : '', actions];
		},
		message('No IPsec security associations.'));
}
