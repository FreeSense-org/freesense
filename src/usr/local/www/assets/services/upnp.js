/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > UPnP IGD & PCP (pinned pkg_edit.php?xml=miniupnpd.xml): the service, the external address, advanced options and the
// access list, in the pinned field order. Saving applies at once.
import {multiselectField, serviceToggle, settingsForm, withHelp} from '../shared/settings-form.js';
import {message} from '../shared/language.js';
import {banner, hint, showWhen} from '../shared/ui.js';

const endpoint = '/api/v1/services/upnp';
const text = (...sentences) => sentences.map(sentence => message(sentence)).join(' ');

const help = {
	enable_upnp: 'Commonly used by game consoles and Microsoft-compatible systems.',
	enable_natpmp: 'Commonly used by Apple-compatible systems.',
	ext_iface: 'The WAN interface containing the default gateway.',
	iface_array: 'Internal interfaces, such as LAN, where the clients reside.',
	stun_host: 'Host name or IP address of an external STUN server, for example stun.3cx.com.',
	stun_port: 'UDP port of the STUN server (default 3478).',
	overridewanip: 'A public address that accepts the inbound connections.',
	download: 'Maximum download speed reported to clients, in kbit/s. Default: the link speed.',
	upload: 'Maximum upload speed reported to clients, in kbit/s. Default: the link speed.',
	presentationurl: 'Management URL reported to clients. Default: the WebUI.',
	modelnumber: 'Model number reported to clients. Default: the firmware version.',
	upnpqueue: 'ALTQ traffic shaping queue for connections passed through port mappings.',
	logpackets: 'Connections of dynamic port maps appear in the firewall log.',
	sysuptime: 'Report the uptime of the firewall instead of the service.',
	permdefault: 'Clients are refused unless an ACL entry allows the request.',
};

const sections = () => [
	{title: message('Service Settings'), icon: 'service', fields: ['enable', 'enable_upnp', 'enable_natpmp', 'ext_iface', 'iface_array'], disclosure: true, open: true,
		help: text('UPnP IGD and PCP let software on local devices create inbound port forwards and firewall permits on their own. Enable the service and one or both protocols.',
			'Only internal interfaces can be selected; the service never listens on WAN.')},
	{title: message('External Address Settings'), icon: 'network', fields: ['enable_stun', 'stun_host', 'stun_port', 'overridewanip'], disclosure: true,
		help: text('The service must know its routable public address. With a public address on the external interface these settings may stay empty.',
			'Behind 1:1 NAT that forwards everything, STUN can find the address and test the NAT type, or a static public address can be entered. With a private address and neither, no ports are mapped.')},
	{title: message('Advanced Settings'), icon: 'settings', fields: ['download', 'upload', 'upnpqueue', 'presentationurl', 'modelnumber', 'logpackets', 'sysuptime'], disclosure: true},
	{title: message('Service Access Control List'), icon: 'packet-filter', fields: ['permdefault', 'acl'], disclosure: true,
		help: text('ACL entries allow or deny port mapping requests of IPv4 clients; they do not apply to IPv6.',
			'Format: [allow or deny] [ext port or range] [int ipaddr or ipaddr/CIDR] [int port or range]. Example: allow 1024-65535 192.168.1.0/24 1024-65535.')},
];

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	if (!state.installed) target.append(banner(message('The UPnP daemon (miniupnpd) is not installed on this system. Settings are saved and applied once it is.'), undefined, 'warn'));
	else if (state.enable && !state.running) target.append(banner(message('The UPnP service is not running.'), undefined, 'warn'));
	const descriptor = registry.operations?.saveUpnpSettings;
	if (!descriptor) {
		target.append(hint(message('Your account may view but not change these settings.')));
		return;
	}
	const settings = settingsForm(target, {operation: 'saveUpnpSettings', descriptor: withHelp(descriptor, help), values: state, title: message('UPnP IGD & PCP'), submit: message('Save'), api, signal,
		sections: sections(), accordion: 'services-upnp',
		fieldEditors: {byName: {iface_array: multiselectField()}},
		saved: receipt => ctx.reload(message(receipt?.message ?? 'UPnP IGD & PCP settings saved.'))});
	serviceToggle(signal, {...settings, name: 'UPnP IGD & PCP', short: 'UPnP', enabled: state.enable, installed: state.installed, running: state.running});
	const form = target.querySelector('form');
	showWhen(form, ['stun_host', 'stun_port'], values => values.enable_stun === true);
}
