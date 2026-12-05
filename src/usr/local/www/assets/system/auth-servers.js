/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > User Manager > Authentication Servers. The LDAP and RADIUS servers users can sign in against: a filterable list, a modal editor
// per type (panels as an accordion for LDAP), a duplicate action, a Test action and delete. Bind passwords and shared secrets are never
// shown: leaving the field empty keeps the stored one. Pinned fields, labels and options are kept (planning/system-menu-gaps.md, package D).
import {registerForm} from '../shared/commands.js';
import {message} from '../shared/language.js';
import {settingsForm} from '../shared/settings-form.js';
import {addButton, asIconButton, badge, button, countLabel, el, emptyState, errorOutput, fieldHelp, helpNote, hint, iconButton, labeled, modal, pager,
	rowActions, toolbar, toolbarFill, formCancel, modalFooter} from '../shared/ui.js';
import {table} from '../shared/page-parts.js';

const base = '/api/v1/system/user-manager/authservers';
const pageSize = 25;
const typeLabels = {ldap: 'LDAP', radius: 'RADIUS'};
const radiusLabels = {PAP: 'PAP', CHAP_MD5: 'MD5-CHAP', MSCHAPv1: 'MS-CHAPv1', MSCHAPv2: 'MS-CHAPv2'};
const serviceLabels = {both: 'Authentication and Accounting', auth: 'Authentication', acct: 'Accounting'};
const scopeLabels = {one: 'One Level', subtree: 'Entire Subtree'};
const stepLabels = {connect: 'Connection', bind: 'Bind', containers: 'Organizational units', server: 'RADIUS server', user: 'User check'};
const flagNames = ['ldap_extended_enabled', 'ldap_rfc2307', 'ldap_rfc2307_userdn', 'ldap_rfc2307_basedn_groups', 'ldap_utf8', 'ldap_nostrip_at', 'ldap_allow_unauthenticated'];
let serial = 0;

const field = (root, name) => root.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');
const row = (root, name) => field(root, name)?.closest('[data-field]');

// The stored record of the page (secrets as "..._set") as the values of the type's editor.
function editorValues(type, server, state) {
	const v = server?.values ?? {};
	if (type === 'radius') {
		const services = v.radius_auth_port && v.radius_acct_port ? 'both' : v.radius_auth_port ? 'auth' : v.radius_acct_port ? 'acct' : 'both';
		return {id: server?.id ?? '', revision: state.revision, name: v.name ?? '', radius_protocol: v.radius_protocol ?? 'MSCHAPv2', radius_host: v.host ?? '', radius_secret: '',
			disable_radius_msg_auth: v.disable_radius_msg_auth === true, radius_srvcs: services, radius_auth_port: Number(v.radius_auth_port || 1812),
			radius_acct_port: Number(v.radius_acct_port || 1813), radius_timeout: Number(v.radius_timeout || 5), radius_nasip_attribute: v.radius_nasip_attribute ?? ''};
	}
	const template = state.options.templates.open;
	const values = {id: server?.id ?? '', revision: state.revision, name: v.name ?? '', ldap_host: v.host ?? '', ldap_port: Number(v.ldap_port || 389),
		ldap_urltype: v.ldap_urltype ?? 'Standard TCP', ldap_caref: v.ldap_caref || 'global', ldap_protver: v.ldap_protver ?? '3', ldap_timeout: Number(v.ldap_timeout || 25),
		ldap_scope: v.ldap_scope ?? 'subtree', ldap_basedn: v.ldap_basedn ?? '', ldapauthcontainers: v.ldap_authcn ?? '', ldap_extended_query: v.ldap_extended_query ?? '',
		ldap_anon: server ? !(v.ldap_binddn && v.ldap_bindpw_set) : true, ldap_binddn: v.ldap_binddn ?? '', ldap_bindpw: '', ldap_tmpltype: server ? '' : 'open',
		ldap_attr_user: v.ldap_attr_user ?? (server ? '' : template.user), ldap_attr_group: v.ldap_attr_group ?? (server ? '' : template.group),
		ldap_attr_member: v.ldap_attr_member ?? (server ? '' : template.member), ldap_attr_groupobj: v.ldap_attr_groupobj ?? '', ldap_pam_groupdn: v.ldap_pam_groupdn ?? ''};
	for (const name of flagNames) values[name] = v[name] === true || (!server && name === 'ldap_allow_unauthenticated' && template.unauthenticated);
	return values;
}

// The editor's descriptor: hidden id and revision, choices that depend on the page data, readable labels for the option values.
function editorDescriptor(type, descriptor, state, editing) {
	const fields = {...descriptor.fields};
	const labels = {};
	if (type === 'ldap') {
		fields.ldap_caref = {type: 'enum', required: true, label: fields.ldap_caref.label, choices: Object.keys(state.options.caChoices)};
		labels.ldap_caref = state.options.caChoices;
		labels.ldap_scope = Object.fromEntries(Object.entries(scopeLabels).map(([key, text]) => [key, message(text)]));
		labels.ldap_tmpltype = {'': message('(none)'), ...Object.fromEntries(Object.entries(state.options.templates).map(([key, item]) => [key, item.desc]))};
		if (editing) delete fields.ldap_tmpltype;
	} else {
		labels.radius_protocol = Object.fromEntries(Object.entries(radiusLabels).map(([key, text]) => [key, message(text)]));
		labels.radius_srvcs = Object.fromEntries(Object.entries(serviceLabels).map(([key, text]) => [key, message(text)]));
	}
	const suggestions = type === 'radius' ? {radius_nasip_attribute: state.options.nasChoices} : undefined;
	return {...descriptor, fields, choiceLabels: labels, suggestions};
}

const ldapSections = [
	{title: 'Server', fields: ['id', 'name', 'ldap_host', 'ldap_port', 'ldap_urltype', 'ldap_caref', 'ldap_protver', 'ldap_timeout']},
	{title: 'Search', fields: ['ldap_scope', 'ldap_basedn', 'ldapauthcontainers', 'ldap_extended_enabled', 'ldap_extended_query'], disclosure: true},
	{title: 'Bind credentials', fields: ['ldap_anon', 'ldap_binddn', 'ldap_bindpw'], disclosure: true},
	{title: 'Attributes', fields: ['ldap_tmpltype', 'ldap_attr_user', 'ldap_attr_group', 'ldap_attr_member', 'ldap_rfc2307', 'ldap_rfc2307_userdn',
		'ldap_rfc2307_basedn_groups', 'ldap_attr_groupobj'], disclosure: true},
	{title: 'Advanced', fields: ['ldap_pam_groupdn', 'ldap_utf8', 'ldap_nostrip_at', 'ldap_allow_unauthenticated'], disclosure: true},
];
const radiusSections = [
	{title: 'Server', fields: ['id', 'name', 'radius_protocol', 'radius_host', 'radius_secret', 'radius_srvcs']},
	{title: 'Ports and timing', fields: ['radius_auth_port', 'radius_acct_port', 'radius_timeout', 'radius_nasip_attribute', 'disable_radius_msg_auth']},
];

// One-line helpers stay visible; the long pinned notes move into popovers (the text is kept, see planning note).
function annotate(form, type, editing) {
	const help = type === 'ldap' ? {
		ldap_host: 'With SSL/TLS or STARTTLS this name MUST match a Subject Alternative Name or the Common Name of the server certificate.',
		ldap_caref: "Validates the server certificate when the transport is 'SSL/TLS Encrypted' or 'STARTTLS Encrypted'. It must match the CA of the server.",
		ldap_timeout: 'Timeout for LDAP operations (seconds)',
		ldapauthcontainers: 'Semicolon separated. Added to the search base DN, or give the full path with a dc= part. Example: CN=Users;DC=example,DC=com or OU=Staff;OU=Freelancers',
		ldap_extended_query: 'Example (MSAD): memberOf=CN=Groupname,OU=MyGroups,DC=example,DC=com. Example (2307): |(&(objectClass=posixGroup)(cn=Groupname)(memberUid=*))',
		ldap_bindpw: editing ? 'Leave empty to keep the stored password.' : 'Needed unless anonymous binds are used.',
		ldap_rfc2307: 'Members are listed on the group object instead of on the user object. Leave off for Active Directory style groups (RFC 2307bis).',
		ldap_rfc2307_userdn: 'Use the DN for the user search, for example "(member=CN=Username,CN=Users,DC=example,DC=com)".',
		ldap_rfc2307_basedn_groups: 'Use the base DN for the group search.',
		ldap_attr_groupobj: 'Object class of groups in RFC 2307 mode, typically "posixGroup" or "group".',
		ldap_pam_groupdn: 'For shell authentication the user must be a member of this group. Example: CN=Remoteshellusers,CN=Users,DC=example,DC=com',
		ldap_utf8: 'Required for international characters; kept as stored, every value is sent as UTF-8.',
		ldap_nostrip_at: 'For example user@host becomes user when this is off.',
		ldap_allow_unauthenticated: 'Kept as stored. A bind with an empty password is never accepted as a sign-in.',
	} : {
		radius_protocol: 'MS-CHAPv2 proves the password without sending it and checks the server in return; it is the default. PAP sends the password hidden with the shared secret. A server that asks a follow-up question (Access-Challenge, for a token) is answered on the sign-in page.',
		radius_secret: editing ? 'Leave empty to keep the stored secret.' : 'The shared secret of the server.',
		disable_radius_msg_auth: 'Removes the Message Authenticator attribute from Access Requests. Needed by some legacy systems.',
		radius_timeout: 'Seconds the server may take to answer. Increase it for interactive two-factor systems.',
		radius_nasip_attribute: 'The IP sent as NAS-IP-Address. It does not change the interface used to reach the server.',
	};
	for (const [name, text] of Object.entries(help)) { const r = row(form, name); if (r) fieldHelp(r, message(text)); };
}

// Show and hide the rows that depend on a choice, as the pinned page does.
function wire(form, type, isNew, state) {
	const show = (name, visible) => { const item = row(form, name); if (item) item.hidden = !visible; };
	const sync = () => {
		if (type === 'ldap') {
			const anonymous = field(form, 'ldap_anon').checked;
			show('ldap_binddn', !anonymous);
			show('ldap_bindpw', !anonymous);
			show('ldap_extended_query', field(form, 'ldap_extended_enabled').checked);
			const rfc = field(form, 'ldap_rfc2307').checked;
			show('ldap_rfc2307_userdn', rfc);
			show('ldap_rfc2307_basedn_groups', rfc);
		} else {
			const services = field(form, 'radius_srvcs').value;
			show('radius_auth_port', services !== 'acct');
			show('radius_acct_port', services !== 'auth');
		}
	};
	const watched = type === 'ldap' ? ['ldap_anon', 'ldap_extended_enabled', 'ldap_rfc2307'] : ['radius_srvcs'];
	for (const name of watched) field(form, name).addEventListener('change', sync);
	sync();
	if (type !== 'ldap') return;
	field(form, 'ldap_urltype').addEventListener('change', event => {
		const port = field(form, 'ldap_port');
		const defaults = new Set(Object.values(state.options.urlTypes).map(String));
		if (port.value === '' || defaults.has(port.value)) port.value = String(state.options.urlTypes[event.target.value] ?? 389);
	});
	field(form, 'ldap_tmpltype')?.addEventListener('change', event => {
		const template = state.options.templates[event.target.value];
		if (!template) return;
		field(form, 'ldap_attr_user').value = template.user;
		field(form, 'ldap_attr_group').value = template.group;
		field(form, 'ldap_attr_member').value = template.member;
		field(form, 'ldap_allow_unauthenticated').checked = template.unauthenticated;
	});
}

// The current values of an open editor, read from its controls by field name.
function collect(form, descriptor) {
	const body = {};
	for (const [name, spec] of Object.entries(descriptor.fields)) {
		const control = field(form, name);
		if (!control) continue;
		body[name] = spec.type === 'boolean' ? control.checked : spec.type === 'integer' ? control.valueAsNumber : control.value;
	}
	return body;
}

function results(box, report) {
	const list = el('ul');
	for (const step of report.steps) {
		const item = el('li');
		item.append(badge(step.ok ? message('OK') : message('Failed'), step.ok ? 'pass' : 'block'), ' ', message(stepLabels[step.step] ?? step.step));
		if (step.detail) item.append(' - ', step.detail);
		list.append(item);
	}
	box.replaceChildren(list);
	if (report.groups?.length) box.append(el('p', message('Groups') + ': ' + report.groups.join(', ')));
}

// Pick containers found on the server (the pinned "Select a container" button): the server is asked with the values on the form.
function containerPicker(form, descriptor, test, api, signal) {
	const open = button(message('Select a container'), async () => {
		const status = errorOutput();
		// A modal over the editor modal: it closes on its own Esc, and the focus returns to the Select a container button.
		const picker = modal({host: form.closest('dialog'), signal});
		const dialog = picker.dialog;
		const heading = el('h2', message('Select LDAP containers for authentication'));
		heading.id = 'auth-containers-' + (++serial);
		picker.labelBy(heading);
		const list = el('div');
		const save = button(message('Save'), () => {
			field(form, 'ldapauthcontainers').value = [...list.querySelectorAll('input:checked')].map(box => box.value).join(';');
			picker.close();
		}, '');
		save.disabled = true;
		dialog.append(heading, list, status, modalFooter(button(message('Cancel'), () => picker.close()), save));
		picker.open();
		list.append(hint(message('Contacting the server...')));
		try {
			const body = {ldap_tmpltype: '', ...collect(form, descriptor), test_username: '', test_password: ''};
			delete body.revision;
			const report = await api.request(test.path, {method: test.method, command: 'testLdapAuthServer', body, signal});
			const current = new Set(field(form, 'ldapauthcontainers').value.split(';').map(part => part.trim()).filter(Boolean));
			list.replaceChildren(...(report.containers.length ? report.containers.map(name => {
				const box = el('input');
				box.type = 'checkbox';
				box.value = name;
				box.checked = current.has(name) || [...current].some(item => name.toLowerCase().startsWith(item.toLowerCase() + ','));
				const wrapper = el('div');
				labeled(wrapper, name, box, {pick: true});
				return wrapper.firstElementChild;
			}) : [hint(message('No containers were found. Check the connection with the Test action.'))]));
			save.disabled = report.containers.length === 0;
		} catch (error) {
			list.replaceChildren();
			status.textContent = error.message || message('The server could not be tested.');
		}
	});
	return open;
}

function openEditor(content, {type, server, duplicate, state, operations}, api, signal, refresh) {
	const editor = modal({host: content, signal});
	const dialog = editor.dialog;
	content.append(dialog);
	const editing = server !== null && !duplicate;
	const body = el('div');
	const heading = el('h2');
	heading.id = 'auth-dialog-' + (++serial);
	editor.labelBy(heading);
	let kind = type;
	const build = () => {
		const save = operations[kind === 'ldap' ? 'saveLdapAuthServer' : 'saveRadiusAuthServer'];
		const testOperation = operations[kind === 'ldap' ? 'testLdapAuthServer' : 'testRadiusAuthServer'];
		const descriptor = editorDescriptor(kind, save, state, editing);
		const values = editorValues(kind, duplicate ? {...server, id: '', values: {...server.values, name: '', ldap_bindpw_set: false, radius_secret_set: false}} : server, state);
		body.replaceChildren();
		const title = editing ? message('Edit {name}', {name: server.name}) : message(kind === 'ldap' ? 'Add LDAP server' : 'Add RADIUS server');
		settingsForm(body, {operation: kind === 'ldap' ? 'saveLdapAuthServer' : 'saveRadiusAuthServer', descriptor, values, title, submit: message('Save'), api, signal,
			sections: kind === 'ldap' ? ldapSections : radiusSections, accordion: 'auth-servers-' + kind,
			saved: async receipt => { editor.close(); await refresh(receipt.message); }});
		const form = body.querySelector('form');
		heading.textContent = title;
		body.querySelector('h2')?.replaceWith(heading);
		annotate(form, kind, editing);
		const identity = row(form, 'id');
		if (identity) identity.hidden = true;
		wire(form, kind, !editing, state);
		if (editing) field(form, 'name').readOnly = true;
		if (kind === 'ldap' && testOperation) row(form, 'ldapauthcontainers')?.append(containerPicker(form, descriptor, testOperation, api, signal));
		formCancel(form, () => editor.close(), message('Cancel'));
	};
	if (!editing) {
		const select = el('select');
		for (const [key, label] of Object.entries(typeLabels)) select.add(new Option(label, key));
		select.value = kind;
		select.addEventListener('change', () => { kind = select.value; build(); });
		const holder = el('div');
		labeled(holder, message('Type'), select);
		dialog.append(holder.firstElementChild);
	}
	dialog.append(body);
	build();
	editor.open(field(dialog, 'name'));
}

// The Test action of a stored server: asks for a user name and password (RADIUS needs them, LDAP can use them), then reports each step.
function openTest(content, {server, state, operations}, api, signal) {
	const type = server.type;
	const operation = operations[type === 'ldap' ? 'testLdapAuthServer' : 'testRadiusAuthServer'];
	const tester = modal({host: content, signal});
	const dialog = tester.dialog;
	const heading = el('h2', message('Test {name}', {name: server.name}));
	heading.id = 'auth-test-' + (++serial);
	tester.labelBy(heading);
	const form = el('form');
	const user = el('input');
	user.name = 'test_username';
	user.autocomplete = 'off';
	user.required = type === 'radius';
	labeled(form, message('Test user name'), user);
	const password = el('input');
	password.type = 'password';
	password.name = 'test_password';
	password.autocomplete = 'new-password';
	labeled(form, message('Test password'), password);
	form.append(
		helpNote(
		message(
		type === 'radius' ? 'RADIUS needs a user name and password to test the server. They are not stored.' : 'Without a user name only the connection, bind and containers are checked. They are not stored.')));
	const output = el('div');
	output.setAttribute('role', 'status');
	const error = errorOutput();
	const run = button(message('Test'), async () => {
		error.textContent = '';
		if (type === 'radius' && user.value === '') { error.textContent = message('Enter a user name to test a RADIUS server.'); user.focus(); return; }
		run.disabled = true;
		output.replaceChildren(hint(message('Contacting the server...')));
		try {
			const body = {...editorValues(type, server, state), test_username: user.value, test_password: password.value};
			delete body.revision;
			if (type === 'ldap' && !body.ldap_anon && !server.values.ldap_bindpw_set) body.ldap_anon = true;
			results(output, await api.request(operation.path, {method: operation.method,
				command: operation.command ?? (type === 'ldap' ? 'testLdapAuthServer' : 'testRadiusAuthServer'), body, signal}));
			password.value = '';
		} catch (failure) {
			output.replaceChildren();
			error.textContent = failure.message || message('The server could not be tested.');
		} finally {
			run.disabled = false;
		}
	}, '');
	form.append(output, error, button(message('Close'), () => tester.close()), run);
	form.addEventListener('submit', event => { event.preventDefault(); run.click(); });
	dialog.append(heading, form);
	tester.open(user);
}

function deleteForm(server, state, descriptor, api, signal, refresh) {
	const form = el('form');
	const submit = el('button', message('Delete'));
	submit.type = 'submit';
	submit.setAttribute('aria-label', message('Delete') + ' ' + server.name);
	asIconButton(submit, 'delete', 'danger');
	form.append(submit, errorOutput());
	registerForm(form, {descriptor, signal, computed: {revision: () => state.revision, id: () => server.id},
		confirmation: () => message('Delete the authentication server {name}?', {name: server.name}),
		async execute(body) {
			await api.request(descriptor.path, {method: descriptor.method, command: 'deleteAuthServer', body, signal});
			if (!signal.aborted) await refresh(message('The authentication server was deleted.'));
		}});
	if (!server.canDelete) {
		submit.disabled = true;
		submit.title = message('In use by {places}', {places: server.usedBy.map(place => message(place)).join(', ')});
	}
	return form;
}

function readFilters() {
	const params = new URLSearchParams(location.hash.slice(1));
	const number = Number.parseInt(params.get('page') ?? '1', 10);
	return {search: params.get('q') ?? '', type: params.get('type') ?? '', page: Number.isSafeInteger(number) && number > 0 ? number : 1};
}

function keepFilters(filters) {
	const params = new URLSearchParams();
	if (filters.search) params.set('q', filters.search);
	if (filters.type) params.set('type', filters.type);
	if (filters.page > 1) params.set('page', String(filters.page));
	const hash = params.toString();
	history.replaceState(history.state, '', location.pathname + location.search + (hash ? '#' + hash : ''));
}

function listing(content, state, operations, api, signal, refresh) {
	const filters = readFilters();
	const bar = toolbar();
	const search = labeled(bar, message('Search authentication servers'), el('input'));
	search.type = 'search';
	search.placeholder = message('Search authentication servers') + '…';
	search.value = filters.search;
	const kinds = labeled(bar, message('Type'), el('select'));
	kinds.add(new Option(message('All types'), ''));
	for (const [key, label] of Object.entries(typeLabels)) kinds.add(new Option(label, key));
	kinds.value = filters.type;
	const count = countLabel(message('authentication server'), message('authentication servers'));
	bar.append(count, toolbarFill());
	const context = {state, operations};
	const create = operations.saveLdapAuthServer || operations.saveRadiusAuthServer;
	const add = kind => addButton(message('Add'), () => openEditor(content, {
		...context, type: operations.saveLdapAuthServer ? 'ldap' : 'radius', server: null, duplicate: false}, api, signal, refresh), kind);
	if (create) bar.append(add());
	const results = el('div');
	const pages = el('div');
	content.append(bar, results, pages);
	function display() {
		const term = search.value.toLowerCase().trim();
		const rows = state.servers.filter(server => (!kinds.value || server.type === kinds.value)
			&& (!term || [server.name, server.host, typeLabels[server.type]].some(text => text.toLowerCase().includes(term))));
		const last = Math.max(1, Math.ceil(rows.length / pageSize));
		filters.page = Math.min(filters.page, last);
		filters.search = search.value;
		filters.type = kinds.value;
		keepFilters(filters);
		count.update(rows.length);
		const shown = rows.slice((filters.page - 1) * pageSize, filters.page * pageSize).map(server => {
			const actions = rowActions();
			if (operations.saveLdapAuthServer || operations.saveRadiusAuthServer) {
				actions.append(iconButton('edit', message('Edit') + ' ' + server.name,
					() => openEditor(content, {...context, type: server.type, server, duplicate: false}, api, signal, refresh)));
				actions.append(iconButton('copy', message('Duplicate') + ' ' + server.name,
					() => openEditor(content, {...context, type: server.type, server, duplicate: true}, api, signal, refresh)));
			}
			if (operations[server.type === 'ldap' ? 'testLdapAuthServer' : 'testRadiusAuthServer']) {
				actions.append(iconButton('play', message('Test') + ' ' + server.name, () => openTest(content, {...context, server}, api, signal)));
			}
			if (operations.deleteAuthServer) actions.append(deleteForm(server, state, operations.deleteAuthServer, api, signal, refresh));
			const used = server.usedBy.length ? badge(message('In use'), 'info') : '-';
			return [server.name, badge(typeLabels[server.type], 'neutral'), server.host, used, actions];
		});
		results.replaceChildren(state.servers.length ? table([message('Server Name'), message('Type'), message('Host Name'), message('Used by'), 'Actions'], shown,
			{sortable: [0, 1, 2], empty: message('No matching authentication servers.')}) : emptyState(message('No authentication servers yet.'),
			message('Add an LDAP or RADIUS server to let users sign in with their directory account.'), create ? add('secondary') : undefined));
		pages.replaceChildren(pager(filters.page, last, target => { filters.page = target; display(); }));
	}
	search.addEventListener('input', () => { filters.page = 1; display(); });
	kinds.addEventListener('change', () => { filters.page = 1; display(); });
	display();
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request(base, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const operations = Object.fromEntries(Object.entries(registry.operations).map(([name, value]) => [name, {...value, command: name}]));
	listing(target, state, operations, api, signal, text => ctx.reload(text));
	if (!state.options.ldapAvailable) target.append(hint(message('The PHP ldap extension is not installed on this system, so LDAP servers cannot be used to sign in.')));
	target.append(hint(message('The built-in Local Database is always available and is not listed here.')));
}
