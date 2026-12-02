/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// VPN > IPsec > Mobile Clients (pinned vpn_ipsec_mobile.php): the same checkbox-then-value rows in the pinned order, grouped in
// accordion panels; values only show while their checkbox is on. Saving stages the change; Apply on this tab activates it.
import {serviceToggle, settingsForm} from '../shared/settings-form.js';
import {banner, hint} from '../shared/ui.js';
import {message} from '../shared/language.js';
import {applyBanner, endpoint, showWhen, control} from './ipsec-tunnels.js';

const sections = [
	{title: 'Mobile Client Support', icon: 'mobile', description: 'Enable IPsec Mobile Client Support.', fields: ['enable']},
	{title: 'Extended Authentication (Xauth)', icon: 'authentication', description: 'Where user names, passwords and groups are checked.',
		fields: ['user_source', 'group_source', 'auth_groups', 'radiusaccounting']},
	{title: 'Client Configuration (mode-cfg)', icon: 'network', description: 'Addresses and networks handed to clients.', disclosure: true,
		fields: ['pool_enable', 'pool_address', 'pool_netbits', 'pool_enable_v6', 'pool_address_v6', 'pool_netbits_v6', 'radius_ip_priority_enable', 'net_list_enable']},
	{title: 'DNS', icon: 'dns', description: 'Default domain, split DNS and DNS servers for clients.', disclosure: true,
		fields: ['dns_domain_enable', 'dns_domain', 'dns_split_enable', 'dns_split', 'dns_server_enable', 'dns_server1', 'dns_server2', 'dns_server3', 'dns_server4']},
	{title: 'Other Client Options', icon: 'settings', description: 'WINS, PFS group, login banner and saved passwords.', disclosure: true,
		fields: ['save_passwd_enable', 'wins_server_enable', 'wins_server1', 'wins_server2', 'pfs_group_enable', 'pfs_group', 'login_banner_enable', 'login_banner']},
	{title: 'RADIUS Advanced Parameters', icon: 'authentication', description: 'Retransmission and socket settings of the EAP-RADIUS plugin.', disclosure: true,
		fields: ['radius_advanced', 'radius_retransmit_base', 'radius_retransmit_timeout', 'radius_retransmit_tries', 'radius_sockets']},
];

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request(endpoint + '/mobile', {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const ops = registry.operations ?? {};
	applyBanner(target, state, ops, api, signal, text => ctx.reload(text));
	if (state.values.enable && !state.hasMobilePhase1) {
		target.append(banner(message('Support for IPsec Mobile Clients is enabled but a Phase 1 definition was not found. Add one on the Tunnels tab.'), null, 'warning'));
	}
	const descriptor = ops.saveIpsecMobile;
	if (!descriptor) {
		target.append(hint(message('Your account can view but not change these settings.')));
		return;
	}
	const settings = settingsForm(target, {operation: 'saveIpsecMobile', descriptor: {...descriptor, choiceLabels: {...descriptor.choiceLabels, user_source: state.sources, auth_groups: state.groups}},
		values: {...state.values, revision: state.revision}, title: message('Mobile Clients'), submit: 'Save', api, signal, sections, accordion: 'vpn-ipsec-mobile',
		alwaysSubmit: Object.keys(descriptor.fields), saved: () => ctx.reload(message('Saved IPsec Mobile Clients configuration. Apply the changes to activate them.'))});
	serviceToggle(signal, {...settings, name: 'Mobile Clients', short: 'mobile clients', enabled: state.values.enable === true, staged: true});
	// The settings form is the last one: the Apply Changes banner has its own form above it.
	const form = [...target.querySelectorAll('form')].at(-1);
	const on = name => control(form, name)?.checked === true;
	showWhen(form, ['auth_groups'], () => on('group_source'));
	showWhen(form, ['pool_address', 'pool_netbits'], () => on('pool_enable'));
	showWhen(form, ['pool_address_v6', 'pool_netbits_v6'], () => on('pool_enable_v6'));
	showWhen(form, ['dns_domain'], () => on('dns_domain_enable'));
	showWhen(form, ['dns_split'], () => on('dns_split_enable'));
	showWhen(form, ['dns_server1', 'dns_server2', 'dns_server3', 'dns_server4'], () => on('dns_server_enable'));
	showWhen(form, ['wins_server1', 'wins_server2'], () => on('wins_server_enable'));
	showWhen(form, ['pfs_group'], () => on('pfs_group_enable'));
	showWhen(form, ['login_banner'], () => on('login_banner_enable'));
	showWhen(form, ['radius_retransmit_base', 'radius_retransmit_timeout', 'radius_retransmit_tries', 'radius_sockets'], () => on('radius_advanced'));
}
