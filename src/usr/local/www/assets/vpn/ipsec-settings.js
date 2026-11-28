/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// VPN > IPsec > Advanced Settings (pinned vpn_ipsec_settings.php): General, Negotiation and performance, Compatibility and
// certificates, Bypass and Logging, as accordion panels in the pinned order. Saving applies at once, like the pinned page.
import {settingsForm} from '../shared/settings-form.js';
import {hint} from '../shared/ui.js';
import {message} from '../shared/language.js';
import {applyBanner, control, endpoint, showWhen} from './ipsec-tunnels.js';

const sections = [
	{title: 'General', icon: 'ipsec', description: 'Unique IDs, filter mode, ports and DNS refresh.',
		fields: ['uniqueids', 'filtermode', 'port', 'port_nat_t', 'dns_interval', 'enableinterfacesuse']},
	{title: 'Negotiation and Performance', icon: 'performance', description: 'Reauthentication, IKEv1 exchanges, retransmission and crypto.', disclosure: true,
		fields: ['makebeforebreak', 'maxexchange', 'ikev2_retransmit_enable', 'ikev2_retransmit_tries', 'ikev2_retransmit_timeout', 'ikev2_retransmit_base',
			'ikev2_retransmit_jitter', 'ikev2_retransmit_limit', 'compression', 'async_crypto']},
	{title: 'Compatibility and Certificates', icon: 'certificate', description: 'CRL checking, PKCS#11, Cisco extensions and IKEv1 quirks.', disclosure: true,
		fields: ['strictcrlpolicy', 'pkcs11support', 'unityplugin', 'acceptunencryptedmainmode']},
	{title: 'Bypass', icon: 'rule', description: 'Traffic that must not enter a tunnel.', disclosure: true, fields: ['autoexcludelanaddress', 'ipsecbypass', 'bypassrules']},
	{title: 'Logging', icon: 'logs', description: 'Log level per strongSwan subsystem.', disclosure: true, fields: ['logging']},
];

const notes = {
	filtermode: 'Where IPsec traffic is filtered. Changing it may break existing rules; review the IPsec and VTI interface rules after a change.',
	enableinterfacesuse: 'Binds strongSwan to the tunnel interfaces only. Known to break IPsec on dynamic IP interfaces; not recommended.',
	dns_interval: 'Seconds between resolving host-name endpoints (default 60).',
	makebeforebreak: 'Creates new IKE/child SAs before deleting old ones on IKEv2 reauthentication. Both peers must support overlapping SAs.',
	maxexchange: 'Maximum number of IKEv1 phase 2 exchanges per IKE SA (3 to 64).',
	async_crypto: 'Parallelises cryptographic jobs. May help on multi-core systems with hardware crypto.',
	acceptunencryptedmainmode: 'Some implementations send the third Main Mode message unencrypted; only enable for such peers.',
	autoexcludelanaddress: 'Traffic from the LAN subnet to the LAN IP address is never sent into a tunnel.',
};

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request(endpoint + '/advanced', {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const ops = registry.operations ?? {};
	applyBanner(target, state, ops, api, signal, text => ctx.reload(text));
	const descriptor = ops.saveIpsecSettings;
	if (!descriptor) {
		target.append(hint(message('Your account can view but not change these settings.')));
		return;
	}
	settingsForm(target, {operation: 'saveIpsecSettings', descriptor, values: {...state.values, revision: state.revision}, title: message('Advanced Settings'),
		submit: 'Save', api, signal, sections, accordion: 'vpn-ipsec-advanced', alwaysSubmit: Object.keys(descriptor.fields),
		saved: receipt => ctx.reload(message(receipt.message ?? 'Saved IPsec advanced settings.'))});
	// The settings form is the last one: the Apply Changes banner has its own form above it.
	const form = [...target.querySelectorAll('form')].at(-1);
	for (const [name, text] of Object.entries(notes)) {
		const row = control(form, name)?.closest('[data-field]');
		if (row) row.append(hint(message(text)));
	}
	const on = name => control(form, name)?.checked === true;
	showWhen(form, ['ikev2_retransmit_tries', 'ikev2_retransmit_timeout', 'ikev2_retransmit_base', 'ikev2_retransmit_jitter',
		'ikev2_retransmit_limit'], () => on('ikev2_retransmit_enable'));
	showWhen(form, ['bypassrules'], () => on('ipsecbypass'));
}
