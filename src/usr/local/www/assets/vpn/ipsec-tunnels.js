/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// VPN > IPsec > Tunnels (pinned vpn_ipsec.php, vpn_ipsec_phase1.php, vpn_ipsec_phase2.php). The phase 1 list with its phase 2
// entries as nested rows, row actions (edit, add phase 2, copy, enable/disable, move, delete), the phase 1 and phase 2 editors as
// tabbed modals with the pinned fields, labels and conditional rows, and Apply Changes while saved changes are not active.
// The nested-row table and the tabbed long-form editor are page-local and liftable to shared/ui.js (requests.md, agent bootstrap).
import {registerForm} from '../shared/commands.js';
import {settingsForm} from '../shared/settings-form.js';
import {addButton, asIconButton, badge, banner, countLabel, el, emptyState, errorOutput, hint, iconButton, labeled, modal, rowActions, tab, tabs,
	toolbar, toolbarFill, formCancel} from '../shared/ui.js';
import {table} from '../shared/page-parts.js';
import {message} from '../shared/language.js';

export const page = '/vpn/ipsec';
export const endpoint = '/api/v1' + page;
let serial = 0;

/** The row of a named control in a settings form. */
export function row(form, name) {
	return form.querySelector(`[name="${name}"], [data-computed="${name}"]`)?.closest('[data-field]') ?? null;
}

export function control(form, name) {
	return form.querySelector(`[name="${name}"], [data-computed="${name}"]`);
}

/** Show the rows of `names` only while `visible()` is true; re-evaluated on every change in the form. */
export function showWhen(form, names, visible) {
	const sync = () => { for (const name of names) row(form, name)?.toggleAttribute('hidden', !visible()); };
	form.addEventListener('change', sync);
	sync();
	return sync;
}

/** Tabs over the panels of a modal settings form (page-local long-form editor, liftable to shared/ui.js). */
export function tabbedPanels(form, sections, label) {
	const panels = new Map([...form.querySelectorAll('[data-form-panel]')].map(panel => [panel.querySelector('[data-panel-title]')?.textContent, panel]));
	const strip = tabs(label);
	const links = new Map();
	const show = name => {
		for (const section of sections) {
			const panel = panels.get(section.title);
			if (panel) panel.hidden = section.title !== name;
		}
		for (const [key, link] of links) {
			if (key === name) link.setAttribute('aria-current', 'page'); else link.removeAttribute('aria-current');
			link.classList.toggle('active', key === name);
		}
	};
	for (const section of sections) {
		const link = tab(message(section.tab), '#ipsec-' + section.tab.toLowerCase().replaceAll(' ', '-'));
		link.addEventListener('click', event => { event.preventDefault(); show(section.title); });
		links.set(section.title, link);
		strip.append(link);
	}
	form.prepend(strip);
	// An invalid field opens its tab (validation never hides an error in a closed tab).
	form.addEventListener('invalid', event => {
		const panel = event.target.closest('[data-form-panel]');
		const owner = [...panels].find(([, p]) => p === panel)?.[0];
		if (owner) show(owner);
	}, true);
	// The shared client un-hides the panel of a bad field, so the selected tab, not the panel, says whether it is in view.
	const ownerOf = field => [...panels].find(([, p]) => p === field.closest('[data-form-panel]'))?.[0];
	new MutationObserver(() => {
		const invalid = [...form.querySelectorAll('[aria-invalid="true"]')].filter(ownerOf);
		if (!invalid.length || invalid.some(field => links.get(ownerOf(field))?.hasAttribute('aria-current'))) return;
		show(ownerOf(invalid[0]));
		invalid[0].focus();
	}).observe(form, {subtree: true, attributes: true, attributeFilter: ['aria-invalid']});
	show(sections[0].title);
	return {show, panels};
}

/** "Apply Changes" banner while the saved IPsec settings are not yet active (the 1.2 dirty flag). */
export function applyBanner(target, state, ops, api, signal, reload) {
	if (!state.installed) target.append(banner('The strongSwan package is not installed. Settings are saved but no tunnel runs until it is installed.', null, 'warning'));
	if (!state.pending || !ops.applyIpsec) return;
	const form = el('form');
	const submit = el('button', message('Apply Changes'));
	submit.type = 'submit';
	form.append(submit, errorOutput());
	registerForm(form, {descriptor: ops.applyIpsec, signal, computed: {revision: () => state.revision}, async execute(body) {
		const receipt = await api.request(ops.applyIpsec.path, {method: ops.applyIpsec.method, command: 'applyIpsec', body, signal});
		if (!signal.aborted) await reload(receipt.message + (receipt.firewall && receipt.firewall !== 'applied' ? ' ' + message('Firewall: {state}', {state: receipt.firewall}) : ''));
	}});
	target.append(banner('The IPsec tunnel configuration has been changed. The changes must be applied for them to take effect.', form, 'info'));
}

const P1_SECTIONS = [
	{tab: 'General', title: 'General Information', icon: 'phase1', description: 'Name, key exchange version and the outer tunnel endpoints.',
		fields: ['descr', 'disabled', 'iketype', 'protocol', 'interface', 'remotegw']},
	{tab: 'Authentication', title: 'Phase 1 Proposal (Authentication)', icon: 'authentication', description: 'How both sides prove who they are.',
		fields: ['authentication_method', 'mode', 'myid_type', 'myid_data', 'peerid_type', 'peerid_data', 'pskey', 'certref', 'caref', 'pkcs11certref', 'pkcs11pin']},
	{tab: 'Proposal', title: 'Phase 1 Proposal (Encryption Algorithm)', icon: 'proposal', description: 'Encryption, hash, PRF and DH group offered, in order.',
		fields: ['encryption', 'prfselect_enable']},
	{tab: 'Expiration', title: 'Expiration and Replacement', icon: 'timeouts', description: 'When the IKE SA is rekeyed, reauthenticated and removed.',
		help: 'Life Time: hard IKE SA life time in seconds (default 28800 for a new entry). Rekey Time: when to rekey (IKEv2), default 90% of the life time. Reauth Time: when to reauthenticate; 0 disables it. Rand Time: random value subtracted from the rekey/reauth time to avoid collisions; defaults to 10% of the life time.',
		fields: ['lifetime', 'rekey_time', 'reauth_time', 'rand_time']},
	{tab: 'Advanced', title: 'Advanced Options', icon: 'settings', description: 'Child SA actions, dead peer detection, NAT and ports.',
		fields: ['startaction', 'closeaction', 'nat_traversal', 'mobike', 'gw_duplicates', 'splitconn', 'tfc_enable', 'tfc_bytes', 'ikeport', 'nattport',
			'dpd_enable', 'dpd_delay', 'dpd_maxfail']},
];

const P2_SECTIONS = [
	{tab: 'General', title: 'General Information', icon: 'phase2', description: 'Name and mode of this child SA.', fields: ['descr', 'disabled', 'mode']},
	{tab: 'Networks', title: 'Networks', icon: 'network', description: 'Local and remote traffic selectors and an optional NAT/BINAT translation.',
		fields: ['localid_type', 'localid_address', 'localid_netbits', 'natlocalid_type', 'natlocalid_address', 'natlocalid_netbits',
			'remoteid_type', 'remoteid_address', 'remoteid_netbits']},
	{tab: 'Proposal', title: 'Phase 2 Proposal (SA/Key Exchange)', icon: 'proposal', description: 'Protocol, encryption and hash algorithms and PFS group.',
		fields: ['proto', 'ealgos', 'halgos', 'pfsgroup']},
	{tab: 'Expiration', title: 'Expiration and Replacement', icon: 'timeouts', description: 'Child SA life, rekey and random times in seconds.',
		fields: ['lifetime', 'rekey_time', 'rand_time']},
	{tab: 'Keep Alive', title: 'Keep Alive', icon: 'monitor', description: 'Ping a host inside the tunnel to keep it up.', fields: ['pinghost', 'keepalive']},
];

const HELP = {
	remotegw: 'IP address or host name of the remote gateway; 0.0.0.0 or :: accepts any peer (responder only).',
	pskey: 'Leave empty to keep the stored key. Use a long, random key.',
	myid_data: 'Value of the local identifier for the selected type.',
	peerid_data: 'Value of the peer identifier for the selected type.',
	gw_duplicates: 'Allow multiple phase 1 entries with the same endpoint; routing to the remote gateway is then not managed.',
	splitconn: 'One child SA per phase 2 for peers that accept a single traffic selector per child SA.',
	localid_netbits: 'Prefix length (0 to 32 for IPv4, 0 to 128 for IPv6).',
	pinghost: 'Sends an ICMP ping through the tunnel periodically from the local network address.',
};

function annotate(form, help) {
	for (const [name, text] of Object.entries(help)) {
		const field = row(form, name);
		if (field && !field.querySelector('[data-field-hint]')) {
			const note = hint(message(text));
			note.dataset.fieldHint = '';
			field.append(note);
		}
	}
}

/** Phase 1 editor: a tabbed modal (pinned vpn_ipsec_phase1.php sections). */
async function phase1Editor(content, ops, api, signal, reload, query) {
	const descriptor = ops.saveIpsecPhase1;
	const data = await api.request(endpoint + '/phase1/edit' + (query.ikeid ? '/' + query.ikeid : ''), {signal, query: new URLSearchParams(query.search ?? '')});
	if (signal.aborted) return;
	const editor = modal({host: content, signal, className: 'is-wide'});
	content.append(editor.dialog);
	const values = {...data.values, revision: data.revision, ikeid: query.ikeid ?? '', mobile: data.mobile};
	const title = data.ikeid ? message('Edit Phase 1') + (values.descr ? ': ' + values.descr : '') : data.mobile ? message('Add Mobile Phase 1') : message('Add Phase 1');
	settingsForm(editor.dialog, {operation: 'saveIpsecPhase1', descriptor: {...descriptor, choiceLabels: {...descriptor.choiceLabels, authentication_method: data.authMethods}},
		values, title, submit: 'Save', api, signal, alwaysSubmit: Object.keys(descriptor.fields),
		sections: P1_SECTIONS.map(({title, icon, description, help, fields}) => ({title, icon, description, help, fields})),
		saved: async () => { editor.close(); await reload('Phase 1 saved. Apply the changes to activate them.'); }});
	const form = editor.dialog.querySelector('form');
	const heading = editor.dialog.querySelector('h2');
	heading.id = 'ipsec-p1-' + (++serial);
	editor.labelBy(heading);
	for (const name of ['ikeid', 'mobile']) row(form, name)?.toggleAttribute('hidden', true);
	// The identity fields sit in the form's loose panel; it holds nothing visible.
	row(form, 'ikeid')?.closest('[data-form-panel]')?.toggleAttribute('hidden', true);
	const auth = control(form, 'authentication_method');
	// Only the methods offered for this entry (mobile methods only on the mobile phase 1).
	if (auth) for (const option of [...auth.options]) if (!Object.hasOwn(data.authMethods, option.value)) option.remove();
	const value = name => control(form, name)?.value ?? '';
	const checked = name => control(form, name)?.checked === true;
	const method = () => value('authentication_method');
	showWhen(form, ['mode'], () => value('iketype') !== 'ikev2');
	showWhen(form, ['remotegw', 'ikeport', 'nattport'], () => !data.mobile);
	showWhen(form, ['startaction'], () => !data.mobile);
	showWhen(form, ['pskey'], () => ['pre_shared_key', 'xauth_psk_server'].includes(method()) && !(data.mobile && method() === 'pre_shared_key'));
	showWhen(form, ['certref'], () => !['pre_shared_key', 'xauth_psk_server', 'pkcs11'].includes(method()));
	showWhen(form, ['caref'], () => ['cert', 'eap-tls', 'xauth_cert_server', 'pkcs11'].includes(method()));
	showWhen(form, ['pkcs11certref', 'pkcs11pin'], () => method() === 'pkcs11');
	showWhen(form, ['myid_data'], () => value('myid_type') !== 'myaddress');
	showWhen(form, ['peerid_data'], () => !['peeraddress', 'any'].includes(value('peerid_type')));
	showWhen(form, ['rekey_time'], () => value('iketype') !== 'ikev1');
	showWhen(form, ['mobike', 'splitconn'], () => value('iketype') === 'ikev2');
	showWhen(form, ['dpd_delay', 'dpd_maxfail'], () => checked('dpd_enable'));
	showWhen(form, ['tfc_bytes'], () => checked('tfc_enable'));
	const psk = control(form, 'pskey');
	if (psk && data.pskSet) psk.placeholder = message('A key is stored; leave empty to keep it');
	annotate(form, HELP);
	tabbedPanels(form, P1_SECTIONS, message('Phase 1 editor sections'));
	formCancel(form, () => editor.close());
	editor.open();
}

/** Phase 2 editor: a tabbed modal (pinned vpn_ipsec_phase2.php sections). */
async function phase2Editor(content, ops, api, signal, reload, query) {
	const descriptor = ops.saveIpsecPhase2;
	const data = await api.request(endpoint + '/phase2/edit' + (query.uniqid ? '/' + query.uniqid : ''), {
		signal, query: new URLSearchParams(query.uniqid ? '' : 'ikeid=' + query.ikeid)});
	if (signal.aborted) return;
	const editor = modal({host: content, signal, className: 'is-wide'});
	content.append(editor.dialog);
	const values = {...data.values, revision: data.revision, uniqid: data.uniqid, ikeid: data.ikeid};
	settingsForm(editor.dialog, {operation: 'saveIpsecPhase2', descriptor: {...descriptor, choiceLabels: {...descriptor.choiceLabels, localid_type: data.localTypes}},
		values, title: (data.uniqid ? message('Edit Phase 2') : message('Add Phase 2')) + ' (' + (data.phase1 || 'P1 ' + data.ikeid) + ')', submit: 'Save', api, signal,
		alwaysSubmit: Object.keys(descriptor.fields), sections: P2_SECTIONS.map(({title, icon, description, fields}) => ({title, icon, description, fields})),
		saved: async () => { editor.close(); await reload('Phase 2 saved. Apply the changes to activate them.'); }});
	const form = editor.dialog.querySelector('form');
	const heading = editor.dialog.querySelector('h2');
	heading.id = 'ipsec-p2-' + (++serial);
	editor.labelBy(heading);
	for (const name of ['uniqid', 'ikeid']) row(form, name)?.toggleAttribute('hidden', true);
	row(form, 'uniqid')?.closest('[data-form-panel]')?.toggleAttribute('hidden', true);
	const value = name => control(form, name)?.value ?? '';
	const tunnel = () => ['tunnel', 'tunnel6', 'vti'].includes(value('mode'));
	showWhen(form, ['localid_type'], tunnel);
	showWhen(form, ['localid_address'], () => tunnel() && ['address', 'network'].includes(value('localid_type')));
	showWhen(form, ['localid_netbits'], () => tunnel() && value('localid_type') === 'network');
	showWhen(form, ['natlocalid_type'], () => tunnel() && value('mode') !== 'vti');
	showWhen(form, ['natlocalid_address'], () => tunnel() && ['address', 'network'].includes(value('natlocalid_type')));
	showWhen(form, ['natlocalid_netbits'], () => tunnel() && value('natlocalid_type') === 'network');
	showWhen(form, ['remoteid_type', 'remoteid_address'], () => tunnel() && !data.mobile);
	showWhen(form, ['remoteid_netbits'], () => tunnel() && !data.mobile && value('remoteid_type') === 'network');
	showWhen(form, ['ealgos'], () => value('proto') === 'esp');
	annotate(form, HELP);
	if (data.mobile) form.querySelector('[data-form-panel]')?.append(hint(message('Remote network: Mobile Client (the virtual address pool of the Mobile Clients tab).')));
	tabbedPanels(form, P2_SECTIONS, message('Phase 2 editor sections'));
	formCancel(form, () => editor.close());
	editor.open();
}

function actionForm(label, iconName, kind, descriptor, computed, confirmation, api, signal, done) {
	const form = el('form');
	const submit = el('button', label);
	submit.type = 'submit';
	submit.setAttribute('aria-label', label);
	asIconButton(submit, iconName, kind);
	form.append(submit, errorOutput('target'), errorOutput());
	registerForm(form, {descriptor, signal, computed, confirmation,
		async execute(body) {
			const receipt = await api.request(descriptor.path, {method: descriptor.method, command: 'ipsecTunnelAction', body, signal});
			if (!signal.aborted) await done(receipt.message);
		}});
	return form;
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const ops = registry.operations ?? {};
	const reload = text => ctx.reload(message(text));
	applyBanner(target, state, ops, api, signal, reload);
	const open1 = query => phase1Editor(target, ops, api, signal, reload, query);
	const open2 = query => phase2Editor(target, ops, api, signal, reload, query);
	const act = ops.ipsecTunnelAction;
	const action = (label, iconName, kind, actionName, id, confirmation) => actionForm(message(label), iconName, kind, act,
		{revision: () => state.revision, action: () => actionName, target: () => id}, confirmation ? () => message(confirmation) : undefined, api, signal, reload);

	const bar = toolbar();
	const search = labeled(bar, message('Search tunnels'), el('input'));
	search.type = 'search';
	search.placeholder = message('Search tunnels…');
	const filter = el('select');
	filter.setAttribute('aria-label', message('Tunnel state'));
	for (const [key, label] of Object.entries({all: 'All tunnels', enabled: 'Enabled', disabled: 'Disabled'})) filter.add(new Option(message(label), key));
	const params = new URLSearchParams(location.search);
	search.value = params.get('q') ?? '';
	filter.value = ['enabled', 'disabled'].includes(params.get('state')) ? params.get('state') : 'all';
	bar.append(filter);
	const count = countLabel('tunnel');
	bar.append(toolbarFill(), count);
	if (ops.saveIpsecPhase1) {
		bar.append(addButton(message('Add P1'), () => open1({})));
		if (!state.hasMobilePhase1 && state.mobileEnabled) bar.append(addButton(message('Add Mobile P1'), () => open1({search: 'mobile=1'}), 'secondary'));
	}
	const results = el('section');
	target.append(bar, results);
	const expanded = new Set(JSON.parse(sessionStorage.getItem('fs-ipsec-expanded') ?? '[]'));
	const display = () => {
		const term = search.value.toLowerCase().trim();
		const keep = new URLSearchParams(location.search);
		if (term) keep.set('q', term); else keep.delete('q');
		if (filter.value !== 'all') keep.set('state', filter.value); else keep.delete('state');
		history.replaceState(history.state, '', location.pathname + (keep.size ? '?' + keep : ''));
		const body = [];
		let shown = 0;
		state.rows.forEach((p1, index) => {
			const text = [p1.descr, p1.remoteGateway, p1.authentication, p1.proposal, p1.connection,
				...p1.phase2.map(p2 => p2.descr + ' ' + p2.local + ' ' + p2.remote)].join(' ').toLowerCase();
			if ((term && !text.includes(term)) || (filter.value === 'enabled' && p1.disabled) || (filter.value === 'disabled' && !p1.disabled)) return;
			shown++;
			const name = el('div');
			const strong = el('strong', p1.descr || p1.connection);
			name.append(strong, el('small', ' ' + p1.connection + ' · ' + p1.iketype + (p1.mode ? ' ' + p1.mode : '')));
			const toggle = el('button', message('{count} phase 2', {count: p1.phase2.length}));
			toggle.type = 'button';
			toggle.className = 'btn btn-link btn-sm';
			toggle.setAttribute('aria-expanded', String(expanded.has(p1.ikeid)));
			toggle.addEventListener('click', () => {
				if (expanded.has(p1.ikeid)) expanded.delete(p1.ikeid); else expanded.add(p1.ikeid);
				sessionStorage.setItem('fs-ipsec-expanded', JSON.stringify([...expanded]));
				display();
			});
			name.append(el('br'), toggle);
			const actions = rowActions();
			if (ops.saveIpsecPhase1) actions.append(iconButton('edit', message('Edit phase 1 {name}', {name: p1.descr || p1.connection}), () => open1({ikeid: p1.ikeid})));
			if (ops.saveIpsecPhase2) actions.append(iconButton('add', message('Add phase 2 to {name}', {name: p1.descr || p1.connection}), () => open2({ikeid: p1.ikeid})));
			if (ops.saveIpsecPhase1 && !p1.mobile) actions.append(iconButton(
				'copy', message('Copy phase 1 {name}', {name: p1.descr || p1.connection}), () => open1({search: 'dup=' + p1.ikeid})));
			if (act) {
				actions.append(action(p1.disabled ? 'Enable' : 'Disable', p1.disabled ? 'play' : 'pause', 'secondary', 'toggle-phase1', p1.ikeid));
				if (index > 0) actions.append(action('Move up', 'arrow-up', 'secondary', 'move-up', p1.ikeid));
				if (index < state.rows.length - 1) actions.append(action('Move down', 'arrow-down', 'secondary', 'move-down', p1.ikeid));
				actions.append(action('Delete', 'delete', 'danger', 'delete-phase1', p1.ikeid, 'Delete phase 1 "' + (p1.descr || p1.connection) + '" and all of its phase 2 entries?'));
			}
			body.push([p1.disabled ? badge(message('Disabled')) : badge(message('Enabled'), 'pass'), name, p1.remoteGateway, p1.authentication, p1.proposal, actions]);
			if (!expanded.has(p1.ikeid)) return;
			for (const p2 of p1.phase2) {
				const label = el('div');
				label.dataset.nestedRow = '';
				label.style.paddingInlineStart = '1.5rem';
				label.append('↳ ', p2.descr || ('P2 ' + p2.reqid), el('small', ' ' + p2.mode));
				const p2actions = rowActions();
				if (ops.saveIpsecPhase2) p2actions.append(iconButton('edit', message('Edit phase 2 {name}', {name: p2.descr || p2.reqid}), () => open2({uniqid: p2.uniqid})));
				if (act) {
					const locked = p2.vtiAssigned;
					const t = action(p2.disabled ? 'Enable' : 'Disable', p2.disabled ? 'play' : 'pause', 'secondary', 'toggle-phase2', p2.uniqid);
					const d = action('Delete', 'delete', 'danger', 'delete-phase2', p2.uniqid, 'Delete phase 2 "' + (p2.descr || p2.reqid) + '"?');
					if (locked) for (const f of [t, d]) { const b = f.querySelector('button'); b.disabled = true; b.title = message('The VTI interface is assigned'); }
					p2actions.append(t, d);
				}
				body.push([p2.disabled ? badge(message('Disabled')) : badge(message('Enabled'), 'pass'), label,
					p2.modeValue === 'transport' ? message('Transport') : p2.local + ' → ' + p2.remote, p2.protocol, p2.proposal, p2actions]);
			}
		});
		results.replaceChildren(body.length ? table(['Status', 'Tunnel', 'Remote gateway / networks', 'Authentication / protocol', 'Proposal', 'Actions'], body)
			: emptyState(state.rows.length ? message('No matching tunnels.') : message('No IPsec tunnels are configured.'), message('Add a phase 1 to start.')));
		count.update(shown);
	};
	search.addEventListener('input', display, {signal});
	filter.addEventListener('change', display, {signal});
	display();
	// Direct links: /vpn/ipsec/phase1/edit[/ikeid], /vpn/ipsec/phase2/edit[/uniqid]?ikeid=N open the editor over the list.
	const query = new URLSearchParams(location.search);
	if (ctx.subPath.startsWith('/phase1/edit')) await open1({ikeid: ctx.id ?? undefined,
		search: query.get('dup') ? 'dup=' + query.get('dup') : query.get('mobile') ? 'mobile=1' : ''});
	else if (ctx.subPath.startsWith('/phase2/edit')) await open2(ctx.id ? {uniqid: ctx.id} : {ikeid: query.get('ikeid')});
}
