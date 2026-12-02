/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > SNMP (pinned services_snmp.php): daemon, traps, modules and interface binding. The community strings are never
// shown; leaving the field empty keeps the stored one. Saving restarts the daemon at once.
import {multiselectField, serviceToggle, settingsForm, withHelp} from '../shared/settings-form.js';
import {message} from '../shared/language.js';
import {banner, hint, showWhen} from '../shared/ui.js';

const endpoint = '/api/v1/services/snmp';
const text = (...sentences) => sentences.map(sentence => message(sentence)).join(' ');
const modules = ['mibii', 'netgraph', 'pf', 'hostres', 'ucd', 'regex'];

const help = {
	pollport: 'Port to accept polling events on (default 161).',
	rocommunity: 'Works like a password for SNMP queries. Use a strong value.',
	trapserver: 'Name or address of the trap server.',
	trapserverport: 'Port to send the traps to (default 162).',
};

const sections = state => [
	{title: message('SNMP Daemon'), icon: 'service', fields: ['enable', 'pollport', 'syslocation', 'syscontact', 'rocommunity'], disclosure: true, open: true,
		help: text('This is the base system SNMP daemon; the Net-SNMP package is a separate service with its own settings.',
			'No firewall rule is added: allow the monitoring hosts yourself where the default rules do not.',
			state.hasCommunity ? 'A read community is stored; leave the field empty to keep it.' : '')},
	{title: message('Interface Binding'), icon: 'network', fields: ['ipprotocol', 'bindip'], disclosure: true},
	{title: message('SNMP Traps'), icon: 'notifications', fields: ['trapenable', 'trapserver', 'trapserverport', 'trapstring'], disclosure: true,
		help: text(state.hasTrapString ? 'A trap string is stored; leave the field empty to keep it.' : 'Traps are sent to the trap server.')},
	{title: message('SNMP Modules'), icon: 'package', fields: modules, disclosure: true, help: text('Host Resources needs MibII.')},
];

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	if (!state.installed) target.append(banner(message('The SNMP daemon is not installed on this system. Settings are saved and applied once it is.'), undefined, 'warn'));
	else if (state.enable && !state.running) target.append(banner(message('The SNMP daemon is not running.'), undefined, 'warn'));
	const descriptor = registry.operations?.saveSnmpSettings;
	if (!descriptor) {
		target.append(hint(message('Your account may view but not change these settings.')));
		return;
	}
	const settings = settingsForm(target, {operation: 'saveSnmpSettings', descriptor: withHelp(descriptor, help), values: state, title: message('SNMP'), submit: message('Save'), api, signal,
		sections: sections(state), accordion: 'services-snmp',
		fieldEditors: {byName: {bindip: multiselectField()}},
		saved: receipt => ctx.reload(message(receipt?.message ?? 'SNMP settings saved.'))});
	serviceToggle(signal, {...settings, name: 'SNMP', enabled: state.enable, installed: state.installed, running: state.running});
	const form = target.querySelector('form');
	showWhen(form, ['trapserver', 'trapserverport', 'trapstring'], values => values.trapenable === true);
	const box = name => form.querySelector('[data-computed="' + name + '"], [name="' + name + '"]');
	const hostres = box('hostres'), mibii = box('mibii');
	const force = () => { if (hostres.checked) mibii.checked = true; };
	hostres.addEventListener('change', force);
	mibii.addEventListener('change', force);
}
