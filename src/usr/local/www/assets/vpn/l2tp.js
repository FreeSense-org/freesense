/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// VPN > L2TP > Configuration (pinned vpn_l2tp.php): the server summary, the settings as an accordion (Server, Client addresses,
// Authentication, Client DNS, RADIUS, Advanced) and Apply, which starts, restarts or stops the L2TP server (the pinned page
// applied on save). Secrets are never sent to the browser: leave a secret empty to keep it. Controls come from shared/ui.js.
import {registerForm} from '../shared/commands.js';
import {message} from '../shared/language.js';
import {facts} from '../shared/page-parts.js';
import {serviceToggle, settingsForm} from '../shared/settings-form.js';
import {badge, banner, card, el, errorOutput, hint, labeled} from '../shared/ui.js';

const endpoint = '/api/v1/vpn/l2tp';
const authLabels = {chap: 'CHAP', 'chap-msv2': 'MS-CHAPv2', pap: 'PAP'};

const sections = state => [
	{title: 'Server', icon: 'service', description: message('Turn the server on and pick where it listens.'), fields: ['enable', 'interface']},
	{title: 'Client addresses', icon: 'network', disclosure: true, open: true, description: message('The addresses the tunnel uses.'),
		help: message(
			'Server address is the gateway address clients use. Pick an unused address just outside the client range; it must not be in use on this firewall. The remote address range starts at the first address handed out to clients.'),
		fields: ['localip', 'remoteip', 'subnet', 'units']},
	{title: 'Authentication', icon: 'authentication', disclosure: true, open: true, description: message('How clients authenticate.'),
		fields: ['paporchap', 'secret', 'clearSecret']},
	{title: 'Client DNS', icon: 'dns', disclosure: true, description: message('DNS servers handed to clients. Leave empty to not push any.'), fields: ['dns1', 'dns2']},
	{title: 'RADIUS', icon: 'authentication', disclosure: true, open: state.radiusEnable,
		description: message('All users are authenticated by the RADIUS server; the local user database is not used.'),
		fields: ['radiusEnable', 'radiusAccounting', 'radiusServer', 'radiusSecret', 'radiusIssueIps']},
	{title: 'Advanced', icon: 'settings', disclosure: true, open: state.mtu !== '', description: message("Leave the MTU empty to use the adapter's default, typically 1500 bytes."),
		fields: ['mtu']},
];

function interfaceEditor(interfaces) {
	return value => {
		const holder = el('div');
		const select = el('select');
		for (const [role, label] of Object.entries(interfaces)) select.add(new Option(label, role));
		select.value = typeof value === 'string' && value ? value : Object.keys(interfaces)[0] ?? '';
		labeled(holder, message('Interface'), select);
		return {group: holder.firstElementChild, read: () => select.value};
	};
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const ops = registry.operations ?? {};
	const summary = card(message('L2TP server'), {status: state.enable ? (state.running ? 'up' : 'down') : undefined});
	const range = state.radiusEnable && state.radiusIssueIps ? message('Assigned by RADIUS') : state.remoteip;
	summary.append(facts([[message('Status'), state.enable ? (state.running ? message('Running') : message('Not running')) : message('Disabled')],
		[message('Server address'), state.localip || '–'], [message('Remote range'), range || '–'], [message('Max users'), String(state.units)],
		[message('Authentication'), (authLabels[state.paporchap] ?? 'CHAP') + (state.radiusEnable ? ' · RADIUS' : '')],
		[message('Users'), String(state.users.length)]]));
	summary.tools.append(badge(state.enable ? message('enabled') : message('disabled'), state.enable ? 'pass' : 'neutral'));
	target.append(summary);
	const save = ops.saveL2tp;
	if (!save) {
		target.append(hint(message('Your account may view but not change these settings.')));
		return;
	}
	const required = Object.entries(save.fields).filter(([, spec]) => spec.required).map(([name]) => name);
	const settings = settingsForm(target, {operation: 'saveL2tp', descriptor: {...save, choiceLabels: {paporchap: authLabels}}, values: state, title: message('Configuration'),
		submit: message('Save'), api, signal, sections: sections(state), alwaysSubmit: required, accordion: 'vpn-l2tp',
		fieldEditors: {byName: {interface: interfaceEditor(state.interfaces)}},
		saved: () => ctx.reload(message('L2TP settings saved. Apply the changes to start or restart the server.'))});
	serviceToggle(signal, {...settings, name: 'L2TP Server', short: 'L2TP', enabled: state.enable, running: state.running, staged: true});
	if (ops.applyL2tp) {
		const apply = el('form');
		const submit = el('button', message('Apply Changes'));
		submit.type = 'submit';
		apply.append(submit, errorOutput());
		registerForm(apply, {descriptor: ops.applyL2tp, signal, computed: {revision: () => state.revision}, async execute(body) {
			const receipt = await api.request(ops.applyL2tp.path, {method: ops.applyL2tp.method, command: 'applyL2tp', body, signal});
			if (!signal.aborted) await ctx.reload(receipt.message);
		}});
		target.append(apply);
	}
	target.append(banner(state.enable ? message('Clients can only reach your network once a firewall rule on the L2TP VPN tab permits their traffic.')
		: message("Don't forget to add a firewall rule to permit traffic from L2TP clients.")));
}
