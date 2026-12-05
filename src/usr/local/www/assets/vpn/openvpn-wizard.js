/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// VPN > OpenVPN > Wizards: the 1.2 Remote Access Server setup wizard, one step at a time with a review before anything is written.
// It chooses or creates the certificate authority and server certificate, sets up the server and adds the two optional firewall rules.
import {applyChanges} from '../shared/apply-changes.js';
import {registerForm} from '../shared/commands.js';
import {message as t} from '../shared/language.js';
import {button, el, errorOutput, hint, labeled, panel, tableWrap} from '../shared/ui.js';

const PAGE = '/vpn/openvpn/wizards';
const STEPS = ['Backend', 'Certificate Authority', 'Server Certificate', 'Server Settings', 'Client Settings', 'Firewall Rules', 'Review'];
// The step that shows each field a refusal names.
const ERROR_STEP = {authtype: 0, authserver: 0, authserver_choice: 0, authserver_name: 0, ca_choice: 1, caref: 1, certref: 2, cert_choice: 2, rule_clients: 5, rule_tunnel: 5};
// The fields of a new LDAP or RADIUS server (the pinned steps 3 and 5): text fields, then the switches.
const LDAP_TEXTS = ['ldap_host', 'ldap_urltype', 'ldap_caref', 'ldap_protver', 'ldap_scope', 'ldap_basedn', 'ldapauthcontainers', 'ldap_extended_query',
	'ldap_binddn', 'ldap_bindpw', 'ldap_attr_user', 'ldap_attr_group', 'ldap_attr_member', 'ldap_attr_groupobj'];
const LDAP_FLAGS = ['ldap_extended_enabled', 'ldap_rfc2307', 'ldap_utf8', 'ldap_nostrip_at', 'ldap_allow_unauthenticated'];
const RADIUS_TEXTS = ['radius_host', 'radius_secret'];
const SERVER_BOOLEANS = ['tlsauth_enable', 'autotls_enable', 'gwredir', 'passtos', 'client2client', 'duplicate_cn', 'dynamic_ip', 'dns_domain_enable',
	'dns_server_enable', 'ntp_server_enable', 'wins_server_enable', 'netbios_enable'];
const SERVER_TEXTS = ['protocol', 'interface', 'local_port', 'description', 'dh_length', 'data_ciphers_fallback', 'digest', 'tunnel_network', 'local_network',
	'maxclients', 'connlimit', 'allow_compression', 'compression', 'topology', 'dns_domain', 'dns_server1', 'dns_server2', 'dns_server3', 'dns_server4',
	'ntp_server1', 'ntp_server2', 'wins_server1', 'wins_server2', 'netbios_ntype', 'netbios_scope'];

const input = (type, value) => {
	const control = el('input');
	control.type = type;
	if (type === 'checkbox') control.checked = Boolean(value);
	else control.value = value ?? '';
	return control;
};
const select = (options, value) => {
	const control = el('select');
	for (const [key, label] of options) control.add(new Option(label, key));
	control.value = value ?? options[0]?.[0] ?? '';
	return control;
};
const pairs = map => Object.entries(map).map(([key, label]) => [key, t(label)]);

// A control that writes what is typed straight into the answers.
function bound(container, label, control, object, key, help) {
	const read = () => { object[key] = control.type === 'checkbox' ? control.checked : control.value; };
	control.addEventListener('input', read);
	control.addEventListener('change', read);
	labeled(container, label, control);
	if (help) {
		const line = el('p', help);
		line.className = 'form-text';
		control.closest('[data-field]').append(line);
	}
	read();
	return control;
}

// The shape of a new certificate (authority or server): the same questions as the Certificates pages.
function certificateFields(box, data, state, prefix) {
	const labels = data.labels;
	bound(box, t('Descriptive name'), input('text', state[prefix + 'descr']), state, prefix + 'descr');
	const type = bound(box, t('Key type'), select(labels.keyTypes.map(name => [name, name]), state[prefix + 'keytype']), state, prefix + 'keytype');
	const length = bound(box, t('Key length'), select(labels.keyLengths.map(bits => [String(bits), bits + ' ' + t('bit')]), state[prefix + 'keylen']), state, prefix + 'keylen');
	const curve = bound(box, t('Elliptic Curve Name'), select(labels.curves.map(name => [name, name]), state[prefix + 'ecname']), state, prefix + 'ecname');
	const show = () => {
		length.closest('[data-field]').hidden = type.value !== 'RSA';
		curve.closest('[data-field]').hidden = type.value !== 'ECDSA';
	};
	type.addEventListener('change', show);
	show();
	bound(box, t('Digest Algorithm'), select(labels.digests.map(name => [name, name.toUpperCase()]), state[prefix + 'digest_alg']), state, prefix + 'digest_alg');
	bound(box, t('Lifetime (days)'), input('number', state[prefix + 'lifetime']), state, prefix + 'lifetime');
	for (const [name, label] of [['commonname', 'Common Name'], ['country', 'Country Code'], ['state', 'State or Province'], ['city', 'City'],
		['organization', 'Organization'], ['organizationalunit', 'Organizational Unit']]) {
		bound(box, t(label), input('text', state[prefix + 'dn_' + name]), state, prefix + 'dn_' + name);
	}
}

function wizard(ctx, view) {
	const {target, api, signal} = ctx;
	const {data} = view;
	const descriptor = view.operations.runOpenVpnWizard;
	const d = data.defaults;
	const authorities = Object.entries(data.options.authorities);
	const certificates = Object.entries(data.options.certificates);
	const backends = Object.entries(data.options.backends);
	const state = {authtype: 'local', authserver: '', authserver_choice: 'existing', authserver_name: '',
		ldap_host: '', ldap_port: '', ldap_urltype: 'Standard TCP', ldap_caref: 'global', ldap_protver: '3', ldap_timeout: '25', ldap_scope: 'subtree', ldap_basedn: '',
		ldapauthcontainers: '', ldap_extended_enabled: false, ldap_extended_query: '', ldap_binddn: '', ldap_bindpw: '', ldap_attr_user: 'cn', ldap_attr_group: 'cn',
		ldap_attr_member: 'member', ldap_rfc2307: false, ldap_attr_groupobj: 'posixGroup', ldap_utf8: false, ldap_nostrip_at: false, ldap_allow_unauthenticated: false,
		radius_host: '', radius_auth_port: '1812', radius_secret: '', ca_choice: authorities.length ? 'existing' : 'new', caref: authorities[0]?.[0] ?? '',
		cert_choice: certificates.length ? 'existing' : 'new', certref: certificates[0]?.[0] ?? '',
		ca_keytype: 'RSA', ca_keylen: '2048', ca_ecname: 'prime256v1', ca_digest_alg: 'sha256', ca_lifetime: d.ca_lifetime, ca_randomserial: true,
		cert_keytype: 'RSA', cert_keylen: '2048', cert_ecname: 'prime256v1', cert_digest_alg: 'sha256', cert_lifetime: d.cert_lifetime,
		server: {protocol: d.protocol, interface: d.interface, local_port: d.local_port, description: '', tlsauth_enable: true, autotls_enable: true,
			dh_length: d.dh_length, data_ciphers: [...d.data_ciphers], data_ciphers_fallback: d.data_ciphers_fallback, digest: d.digest, tunnel_network: '',
			local_network: '', maxclients: '', connlimit: '', allow_compression: d.allow_compression, compression: d.compression, topology: d.topology,
			gwredir: false, passtos: false, client2client: false, duplicate_cn: false, dynamic_ip: false, dns_domain_enable: false, dns_domain: '',
			dns_server_enable: false, dns_server1: '', dns_server2: '', dns_server3: '', dns_server4: '', ntp_server_enable: false, ntp_server1: '', ntp_server2: '',
			wins_server_enable: false, wins_server1: '', wins_server2: '', netbios_enable: false, netbios_ntype: '0', netbios_scope: ''},
		rule_clients: true, rule_tunnel: true};
	let step = 0;

	target.replaceChildren();
	const heading = el('h2', t('OpenVPN Remote Access Server Setup'));
	heading.className = 'h5 mb-3';
	const stepper = el('ol');
	stepper.dataset.stepper = '';
	const form = el('form');
	const content = el('div');
	const back = button(t('Back'), () => go(step - 1));
	const next = button(t('Next'), () => { if (valid()) go(step + 1); }, '');
	const finish = el('button', t('Finish'));
	finish.type = 'submit';
	const cancel = button(t('Cancel'), () => ctx.navigate('/vpn/openvpn/servers'));
	const problem = errorOutput();
	problem.removeAttribute('data-form-error');
	const bar = el('div');
	bar.dataset.formActions = '';
	bar.className = 'd-flex flex-wrap justify-content-end gap-3 mt-7';
	bar.append(cancel, back, next, finish);
	const errors = el('div');
	for (const name of Object.keys(descriptor.fields)) errors.append(errorOutput(name));
	form.append(content, problem, errors, errorOutput(), bar);
	target.append(heading, stepper, form);

	const valid = () => {
		problem.textContent = '';
		const server = state.server;
		if (step === 0 && state.authtype !== 'local' && state.authserver_choice === 'existing' && !state.authserver) {
			problem.textContent = t('Choose an authentication server or create a new one.');
		} else if (step === 0 && state.authtype !== 'local' && state.authserver_choice === 'new') {
			if (!state.authserver_name.trim()) problem.textContent = t('Enter a descriptive name for the server.');
			else if (!state[state.authtype === 'ldap' ? 'ldap_host' : 'radius_host'].trim()) problem.textContent = t('Enter the host name or IP address of the server.');
			else if (state.authtype === 'ldap' && !state.ldapauthcontainers.trim()) problem.textContent = t('Enter at least one authentication container.');
			else if (state.authtype === 'radius' && !state.radius_secret) problem.textContent = t('Enter the shared secret.');
		} else if (step === 3) {
			if (!server.description.trim()) problem.textContent = t('Enter a description of the server.');
			else if (!server.tunnel_network.trim()) problem.textContent = t('A tunnel network must be specified.');
		}
		return !problem.textContent;
	};

	// The authentication server: one of the saved servers of the chosen type, or a new one with the pinned step 3 (LDAP) or step 5 (RADIUS) fields.
	const backendFields = box => {
		const names = Object.keys(data.options.backendTypes).filter(name => data.options.backendTypes[name] === state.authtype);
		if (!names.includes(state.authserver)) state.authserver = names[0] ?? '';
		if (!names.length) state.authserver_choice = 'new';
		const choice = bound(box, t('Authentication server'), select(pairs(data.labels.choices), state.authserver_choice), state, 'authserver_choice');
		choice.options[0].disabled = names.length === 0;
		const existing = el('div');
		bound(existing, t('Authentication server'), select(names.map(name => [name, name]), state.authserver), state, 'authserver');
		existing.append(hint(t('Change authentication servers under System > User Manager.')));
		const created = el('div');
		bound(created, t('Descriptive name'), input('text', state.authserver_name), state, 'authserver_name');
		if (state.authtype === 'ldap') {
			bound(created, t('Hostname or IP address'), input('text', state.ldap_host), state, 'ldap_host',
				t('When using SSL/TLS or STARTTLS, this host name must match the LDAP server certificate.'));
			bound(created, t('Port value'), input('number', state.ldap_port), state, 'ldap_port', t('Leave empty for the default of the transport (389, or 636 for SSL/TLS).'));
			bound(created, t('Transport'), select(data.options.transports.map(name => [name, name]), state.ldap_urltype), state, 'ldap_urltype');
			bound(created, t('Peer Certificate Authority'), select(Object.entries(data.options.peerAuthorities), state.ldap_caref), state, 'ldap_caref', t('Used for SSL/TLS and STARTTLS.'));
			bound(created, t('Protocol version'), select(data.options.protocolVersions.map(version => [version, version]), state.ldap_protver), state, 'ldap_protver');
			bound(created, t('Server Timeout'), input('number', state.ldap_timeout), state, 'ldap_timeout');
			bound(created, t('Level'), select([['subtree', t('Entire Subtree')], ['one', t('One Level')]], state.ldap_scope), state, 'ldap_scope');
			bound(created, t('Base DN'), input('text', state.ldap_basedn), state, 'ldap_basedn');
			bound(created, t('Authentication containers'), input('text', state.ldapauthcontainers), state, 'ldapauthcontainers',
				t('Semicolon separated. Each is added in front of the Base DN, or is a full container path.'));
			bound(created, t('Extended query'), input('checkbox', state.ldap_extended_enabled), state, 'ldap_extended_enabled');
			bound(created, t('Query'), input('text', state.ldap_extended_query), state, 'ldap_extended_query');
			bound(created, t('User DN'), input('text', state.ldap_binddn), state, 'ldap_binddn', t('If left empty, an anonymous bind is done.'));
			bound(created, t('Password'), input('password', state.ldap_bindpw), state, 'ldap_bindpw');
			bound(created, t('User naming attribute'), input('text', state.ldap_attr_user), state, 'ldap_attr_user');
			bound(created, t('Group naming attribute'), input('text', state.ldap_attr_group), state, 'ldap_attr_group');
			bound(created, t('Group member attribute'), input('text', state.ldap_attr_member), state, 'ldap_attr_member');
			bound(created, t('RFC 2307 Groups'), input('checkbox', state.ldap_rfc2307), state, 'ldap_rfc2307');
			bound(created, t('Group Object Class'), input('text', state.ldap_attr_groupobj), state, 'ldap_attr_groupobj');
			bound(created, t('UTF8 Encode'), input('checkbox', state.ldap_utf8), state, 'ldap_utf8');
			bound(created, t('Username Alterations'), input('checkbox', state.ldap_nostrip_at), state, 'ldap_nostrip_at');
			bound(created, t('Allow unauthenticated bind'), input('checkbox', state.ldap_allow_unauthenticated), state, 'ldap_allow_unauthenticated');
		} else {
			bound(created, t('Hostname or IP address'), input('text', state.radius_host), state, 'radius_host');
			bound(created, t('Authentication port'), input('number', state.radius_auth_port), state, 'radius_auth_port');
			bound(created, t('Shared Secret'), input('password', state.radius_secret), state, 'radius_secret');
		}
		box.append(existing, created);
		const show = () => { existing.hidden = state.authserver_choice !== 'existing'; created.hidden = state.authserver_choice !== 'new'; };
		choice.addEventListener('change', show);
		show();
	};

	const draw = () => {
		content.replaceChildren();
		const box = panel(t(STEPS[step]), false, {icon: step === 6 ? 'check' : 'shield'});
		content.append(box);
		const server = state.server;
		if (step === 0) {
			const type = bound(box, t('Type of Server'), select(pairs(data.labels.authTypes), state.authtype), state, 'authtype', t('Choose where the users of this VPN are checked.'));
			type.addEventListener('change', () => { state.authserver = ''; state.authserver_choice = 'existing'; draw(); });
			if (state.authtype !== 'local') backendFields(box);
		} else if (step === 1) {
			const choice = bound(box, t('Certificate Authority'), select(pairs(data.labels.choices), state.ca_choice), state, 'ca_choice');
			const existing = el('div');
			bound(existing, t('Certificate Authority'), select(authorities.map(([id, label]) => [id, label]), state.caref), state, 'caref');
			const created = el('div');
			certificateFields(created, data, state, 'ca_');
			bound(created, t('Randomize Serial'), input('checkbox', state.ca_randomserial), state, 'ca_randomserial');
			box.append(existing, created);
			const show = () => { existing.hidden = choice.value !== 'existing'; created.hidden = choice.value !== 'new'; };
			choice.addEventListener('change', show);
			show();
		} else if (step === 2) {
			const choice = bound(box, t('Server Certificate'), select(pairs(data.labels.choices), state.cert_choice), state, 'cert_choice');
			const existing = el('div');
			bound(existing, t('Certificate'), select(certificates.map(([id, c]) => [id, c.label]), state.certref), state, 'certref');
			const created = el('div');
			certificateFields(created, data, state, 'cert_');
			box.append(existing, created);
			const show = () => { existing.hidden = choice.value !== 'existing'; created.hidden = choice.value !== 'new'; };
			choice.addEventListener('change', show);
			show();
		} else if (step === 3) {
			bound(box, t('Description'), input('text', server.description), server, 'description', t('A name for this server, up to {number} characters.', {number: data.descriptionBytes}));
			bound(box, t('Interface'), select(Object.entries(data.options.interfaces).map(([key, label]) => [key, label]), server.interface), server, 'interface');
			bound(box, t('Protocol'), select(pairs(data.labels.protocols), server.protocol), server, 'protocol');
			bound(box, t('Local port'), input('number', server.local_port), server, 'local_port');
			bound(box, t('TLS Authentication'), input('checkbox', server.tlsauth_enable), server, 'tlsauth_enable', t('Adds HMAC authentication to the control channel.'));
			bound(box, t('Generate TLS Key'), input('checkbox', server.autotls_enable), server, 'autotls_enable');
			bound(box, t('DH Parameter Length'), select(pairs(data.labels.dhLengths), server.dh_length), server, 'dh_length');
			const ciphers = select(Object.entries(data.options.ciphers).map(([key, label]) => [key, label]));
			ciphers.multiple = true;
			for (const option of ciphers.options) option.selected = server.data_ciphers.includes(option.value);
			ciphers.addEventListener('change', () => { server.data_ciphers = Array.from(ciphers.selectedOptions, option => option.value); });
			labeled(box, t('Data Encryption Algorithms'), ciphers);
			bound(box, t('Fallback Data Encryption Algorithm'), select(Object.entries(data.options.ciphers).map(([key, label]) => [key, label]), server.data_ciphers_fallback), server, 'data_ciphers_fallback');
			bound(box, t('Auth Digest Algorithm'), select(Object.entries(data.options.digests).map(([key, label]) => [key, label]), server.digest), server, 'digest');
			bound(box, t('IPv4 Tunnel Network'), input('text', server.tunnel_network), server, 'tunnel_network', t('The network the clients receive addresses from, such as 10.0.8.0/24.'));
			bound(box, t('Redirect Gateway'), input('checkbox', server.gwredir), server, 'gwredir', t('Force all client traffic through the tunnel.'));
			bound(box, t('IPv4 Local Network'), input('text', server.local_network), server, 'local_network', t('Networks behind this firewall the clients may reach, separated by commas.'));
			bound(box, t('Concurrent Connections'), input('number', server.maxclients), server, 'maxclients');
			bound(box, t('Duplicate Connection Limit'), input('number', server.connlimit), server, 'connlimit');
			bound(box, t('Allow Compression'), select(pairs(data.labels.allowCompression), server.allow_compression), server, 'allow_compression');
			bound(box, t('Compression'), select(pairs(data.labels.compression), server.compression), server, 'compression');
			bound(box, t('Type-of-Service'), input('checkbox', server.passtos), server, 'passtos');
			bound(box, t('Inter-Client Communication'), input('checkbox', server.client2client), server, 'client2client');
			bound(box, t('Duplicate Connections'), input('checkbox', server.duplicate_cn), server, 'duplicate_cn');
			bound(box, t('Dynamic IP'), input('checkbox', server.dynamic_ip), server, 'dynamic_ip');
			bound(box, t('Topology'), select(pairs(data.labels.topologies), server.topology), server, 'topology');
		} else if (step === 4) {
			const section = (title, flag, rows) => {
				const part = panel(t(title), true, {icon: 'sliders'});
				const inner = el('div');
				const enable = bound(part, t('Provide the setting to clients'), input('checkbox', server[flag]), server, flag);
				for (const [key, label] of rows) bound(inner, t(label), input('text', server[key]), server, key);
				part.append(inner);
				const show = () => { inner.hidden = !enable.checked; };
				enable.addEventListener('change', show);
				show();
				content.append(part);
			};
			content.replaceChildren();
			section('DNS Default Domain', 'dns_domain_enable', [['dns_domain', 'DNS Default Domain']]);
			section('DNS Servers', 'dns_server_enable', [['dns_server1', 'DNS Server 1'], ['dns_server2', 'DNS Server 2'], ['dns_server3', 'DNS Server 3'], ['dns_server4', 'DNS Server 4']]);
			section('NTP Servers', 'ntp_server_enable', [['ntp_server1', 'NTP Server 1'], ['ntp_server2', 'NTP Server 2']]);
			section('WINS Servers', 'wins_server_enable', [['wins_server1', 'WINS Server 1'], ['wins_server2', 'WINS Server 2']]);
			section('NetBIOS Options', 'netbios_enable', [['netbios_scope', 'NetBIOS Scope ID']]);
		} else if (step === 5) {
			bound(box, t('Firewall Rule'), input('checkbox', state.rule_clients), state, 'rule_clients',
				t('Let clients connect to the server: adds a pass rule for the server port on the chosen interface.'));
			bound(box, t('OpenVPN rule'), input('checkbox', state.rule_tunnel), state, 'rule_tunnel',
				t('Let traffic of connected clients pass: adds a pass rule on the OpenVPN tab.'));
		} else {
			const grid = el('table');
			const rows = grid.createTBody();
			const add = (label, value) => {
				const line = rows.insertRow();
				line.insertCell().textContent = label;
				line.insertCell().textContent = value;
			};
			add(t('Type of Server'), t(data.labels.authTypes[state.authtype]) + (state.authtype === 'local' ? ''
				: ': ' + (state.authserver_choice === 'new' ? t('New: {name}', {name: state.authserver_name}) : state.authserver)));
			add(t('Certificate Authority'), state.ca_choice === 'new' ? t('New: {name}', {name: state.ca_descr || ''}) : data.options.authorities[state.caref] ?? '');
			add(t('Server Certificate'), state.cert_choice === 'new' ? t('New: {name}', {name: state.cert_descr || ''}) : data.options.certificates[state.certref]?.label ?? '');
			add(t('Description'), server.description);
			add(t('Interface'), (data.options.interfaces[server.interface] ?? server.interface) + ', ' + t(data.labels.protocols[server.protocol]) + ', ' + server.local_port);
			add(t('IPv4 Tunnel Network'), server.tunnel_network);
			add(t('Firewall Rules'), [state.rule_clients ? t('Firewall Rule') : '', state.rule_tunnel ? t('OpenVPN rule') : ''].filter(Boolean).join(', ') || t('None'));
			box.append(tableWrap(grid), hint(t('Finishing creates the listed certificates, the server and the rules. Apply Changes loads the new firewall rules.')));
		}
	};
	const go = index => {
		step = Math.max(0, Math.min(STEPS.length - 1, index));
		problem.textContent = '';
		stepper.replaceChildren(...STEPS.map((label, at) => {
			const item = el('li', t(label));
			item.dataset.state = at === step ? 'current' : at < step ? 'done' : '';
			if (at === step) item.setAttribute('aria-current', 'step');
			return item;
		}));
		back.disabled = step === 0;
		next.hidden = step === STEPS.length - 1;
		finish.hidden = step !== STEPS.length - 1;
		draw();
	};

	const optional = value => value === '' || value === undefined || value === null ? undefined : value;
	const creating = type => state.authtype === type && state.authserver_choice === 'new';
	const computed = {revision: () => data.revision, authtype: () => state.authtype,
		authserver: () => state.authtype === 'local' || state.authserver_choice === 'new' ? undefined : state.authserver,
		authserver_choice: () => state.authtype === 'local' ? undefined : state.authserver_choice,
		authserver_name: () => state.authtype !== 'local' && state.authserver_choice === 'new' ? optional(state.authserver_name) : undefined,
		ca_choice: () => state.ca_choice, caref: () => state.ca_choice === 'existing' ? state.caref : undefined,
		cert_choice: () => state.cert_choice, certref: () => state.cert_choice === 'existing' ? state.certref : undefined,
		ca_randomserial: () => state.ca_choice === 'new' ? Boolean(state.ca_randomserial) : undefined,
		data_ciphers: () => state.server.data_ciphers, rule_clients: () => Boolean(state.rule_clients), rule_tunnel: () => Boolean(state.rule_tunnel)};
	for (const name of [...LDAP_TEXTS]) computed[name] = () => creating('ldap') ? optional(state[name]) : undefined;
	for (const name of LDAP_FLAGS) computed[name] = () => creating('ldap') ? Boolean(state[name]) : undefined;
	for (const name of ['ldap_port', 'ldap_timeout']) computed[name] = () => creating('ldap') && state[name] !== '' ? Number(state[name]) : undefined;
	for (const name of RADIUS_TEXTS) computed[name] = () => creating('radius') ? optional(state[name]) : undefined;
	computed.radius_auth_port = () => creating('radius') && state.radius_auth_port !== '' ? Number(state.radius_auth_port) : undefined;
	for (const prefix of ['ca_', 'cert_']) {
		const when = () => state[prefix === 'ca_' ? 'ca_choice' : 'cert_choice'] === 'new';
		for (const name of ['descr', 'keytype', 'keylen', 'ecname', 'digest_alg', 'dn_commonname', 'dn_country', 'dn_state', 'dn_city', 'dn_organization', 'dn_organizationalunit']) {
			computed[prefix + name] = () => when() ? optional(state[prefix + name]) : undefined;
		}
		computed[prefix + 'lifetime'] = () => when() && state[prefix + 'lifetime'] !== '' ? Number(state[prefix + 'lifetime']) : undefined;
	}
	for (const name of SERVER_BOOLEANS) computed[name] = () => Boolean(state.server[name]);
	for (const name of SERVER_TEXTS) computed[name] = () => optional(state.server[name]);
	registerForm(form, {descriptor, signal, computed, async execute(values) {
		try {
			await api.request(descriptor.path, {method: descriptor.method, command: 'runOpenVpnWizard', body: values, signal});
		} catch (error) {
			const first = Object.keys(error.fields ?? {})[0] ?? '';
			const at = ERROR_STEP[first] ?? (first.startsWith('ldap') || first.startsWith('radius_') ? 0 : first.startsWith('ca_') ? 1 : first.startsWith('cert_') ? 2 : 3);
			if (error.fields && Object.keys(error.fields).length) {
				go(at);
				problem.textContent = Object.values(error.fields)[0];
				return;
			}
			throw error;
		}
		if (!signal.aborted) await ctx.navigate('/vpn/openvpn/servers', t('The OpenVPN server was set up.'));
	}});
	go(0);
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [data, registry] = await Promise.all([api.request('/api/v1' + PAGE, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	await applyChanges(target, {operations: registry.operations, operation: 'applyFirewallRules', api, signal});
	if (signal.aborted) return;
	if (!registry.operations.runOpenVpnWizard) {
		target.append(hint(t('This account may read the wizard but not run it.')));
		return;
	}
	wizard(ctx, {data, operations: registry.operations});
}
