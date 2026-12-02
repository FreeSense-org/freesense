/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > Advanced > Networking. One descriptor-driven form (settingsForm). The DUID type decides which DUID fields show;
// help sits under its field as on the pinned page; a setting that is saved but used by a service that is not part of 2.0
// yet says so under its field. Every control comes from shared/ui.js roles.
import {settingsForm} from '../shared/settings-form.js';
import {button, el, hint, style} from '../shared/ui.js';
import {message as translated} from '../shared/language.js';

const operation = 'saveAdvancedNetwork';

const sections = [
	{title: 'DHCP Options', fields: ['radvddebug', 'dhcp6debug', 'dhcp6norelease', 'ipv6duidtype', 'global-v6duid', 'ipv6duidllt_time',
		'ipv6duidllt_ll', 'ipv6duiden_en', 'ipv6duiden_id', 'ipv6duidll', 'ipv6duiduuid']},
	{title: 'IPv6 Options', fields: ['ipv6allow', 'prefer_ipv4', 'ipv6dontcreatelocaldns']},
	{title: 'Network Interfaces', fields: ['sharednet', 'ip_change_kill_states']},
];

const help = {
	radvddebug: 'Log all radvd log levels.',
	dhcp6debug: 'Start DHCP6 client in debug mode.',
	dhcp6norelease: 'The DHCPv6 client will send a release to the ISP on exit, and some ISPs then release the allocated address or ' +
		'prefix. This option prevents that signal ever being sent.',
	ipv6duidtype: 'A DHCPv6 Unique Identifier (DUID) is used by the firewall when requesting an IPv6 address. By default, the ' +
		'firewall automatically creates a dynamic DUID-LLT which is not saved in the firewall configuration. To ensure that the ' +
		'same DUID is retained by the firewall at all times, enter a DUID in this section. The new DUID will take effect after a ' +
		'reboot or when the WAN interface(s) are reconfigured by the firewall. If the firewall is configured to use a RAM disk ' +
		'for /var, the best practice is to store a DUID here; otherwise, the DUID will change on each reboot. ' +
		'Changing the DUID changes the identity your ISP sees, which can lose the delegated prefix.',
	'global-v6duid': 'You may use the Copy DUID button to copy the system detected DUID shown in the placeholder.',
	ipv6duidllt_time: 'Time (seconds) since midnight, Jan 1, 2000 UTC.',
	ipv6duidllt_ll: 'Link-layer address.',
	ipv6duiden_en: 'IANA Private Enterprise Number.',
	ipv6duiden_id: 'Identifier (variable length).',
	ipv6duidll: 'Link-layer address.',
	ipv6duiduuid: 'Universally Unique Identifier.',
	ipv6allow: 'All IPv6 traffic will be blocked by the firewall unless this box is checked. NOTE: This does not disable any ' +
		'IPv6 features on the firewall, it only blocks traffic.',
	prefer_ipv4: 'Prefer to use IPv4 even if IPv6 is available. By default, if IPv6 is configured and a hostname resolves IPv6 ' +
		'and IPv4 addresses, IPv6 will be used. If this option is selected, IPv4 will be preferred over IPv6.',
	ipv6dontcreatelocaldns: 'Do not generate local IPv6 DNS entries for LAN interfaces. If a LAN interface\'s IPv6 configuration ' +
		'is set to Track, and the tracked interface loses connectivity, it can cause connections to this firewall that were ' +
		'established via hostname to fail. This can happen unintentionally when accessing the firewall by hostname, since by ' +
		'default both IPv4 and IPv6 entries are added to the system\'s DNS. Enabling this option prevents those IPv6 records ' +
		'from being created.',
	sharednet: 'Suppress ARP messages. This option will suppress ARP log messages when multiple interfaces reside on the same ' +
		'broadcast domain.',
	ip_change_kill_states: 'Reset all states if WAN IP Address changes. This option resets all states when a WAN IP Address ' +
		'changes instead of only states associated with the previous IP Address.',
};

const duidFields = {
	0: ['global-v6duid'], 1: ['ipv6duidllt_time', 'ipv6duidllt_ll'], 2: ['ipv6duiden_en', 'ipv6duiden_id'], 3: ['ipv6duidll'], 4: ['ipv6duiduuid'],
};
const placeholders = {
	ipv6duidllt_ll: 'xx:xx:xx:xx:xx:xx', ipv6duiden_en: 'Enterprise Number', ipv6duiden_id: 'xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx',
	ipv6duidll: 'xx:xx:xx:xx:xx:xx', ipv6duiduuid: '00000000-0000-0000-0000-000000000000',
};
const noDuid = '--:--:--:--:--:--:--:--:--:--:--:--:--:--:--:--';
const y2kOffset = 946684800;

const field = (form, name) => form.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');

function annotate(form, state) {
	let serial = 0;
	for (const [name, text] of Object.entries(help)) {
		const control = field(form, name);
		if (!control) continue;
		const note = hint(text);
		note.id = 'advanced-network-help-' + (++serial);
		note.dataset.helpFor = name;
		control.setAttribute('aria-describedby', [control.getAttribute('aria-describedby'), note.id].filter(Boolean).join(' '));
		const anchor = control.closest('[data-field]') ?? control;
		anchor.after(note);
		if (state.deferred?.[name]) {
			const deferred = hint(state.deferred[name]);
			deferred.dataset.helpFor = name;
			note.after(deferred);
		}
	}
	for (const [name, text] of Object.entries(placeholders)) {
		const control = field(form, name);
		if (control) control.placeholder = text;
	}
	field(form, 'global-v6duid').placeholder = state.detectedDuid ?? noDuid;
}

function duidSwitch(form, state) {
	const select = field(form, 'ipv6duidtype');
	const sync = () => {
		const visible = duidFields[select.value] ?? [];
		for (const names of Object.values(duidFields)) {
			for (const name of names) {
				const shown = visible.includes(name);
				const control = field(form, name);
				control.closest('[data-field]').hidden = !shown;
				for (const note of form.querySelectorAll('[data-help-for="' + name + '"], [data-error-for="' + name + '"]')) note.hidden = !shown;
			}
		}
		const time = field(form, 'ipv6duidllt_time');
		if (select.value === '1' && time.value === '') time.value = String(Math.floor(Date.now() / 1000) - y2kOffset);
	};
	select.addEventListener('change', sync);
	sync();
	const raw = field(form, 'global-v6duid');
	const copy = button(translated('Copy DUID'), () => { if (state.detectedDuid) raw.value = state.detectedDuid; });
	copy.disabled = !state.detectedDuid;
	copy.setAttribute('aria-label', translated('Copy the detected DUID into the Raw DUID field'));
	const note = form.querySelector('[data-help-for="global-v6duid"]');
	(note ?? raw.closest('[data-field]')).after(copy);
	copy.dataset.helpFor = 'global-v6duid';
}

function nicLink(form) {
	const link = el('a', translated('Open NIC Settings'));
	link.href = '/interfaces/nic-settings';
	link.dataset.page = '';
	style(link, 'button.secondary');
	const group = el('div');
	group.append(link, hint(translated('Offloads and driver tuning (flow control, interrupt moderation, queues) are set per network adapter. ') +
		'Packet processing threads and network buffers are on System > Advanced > Performance.'));
	field(form, 'sharednet').closest('[data-field]').before(group);
}

async function advancedNetworkPage(content, api, signal, saved) {
	const [state, registry] = await Promise.all([api.request('/api/v1/system/advanced/network', {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	if (state.kept?.ipv6nat || state.kept?.use_if_pppoe) {
		const kept = [state.kept.ipv6nat ? 'IPv6 over IPv4 tunneling' : '', state.kept.use_if_pppoe ? 'the if_pppoe PPPoE driver' : ''].filter(Boolean);
		content.append(style(el('p', translated('Imported settings kept unchanged and no longer editable here: ') + kept.join(' and ') + '.'), 'notice'));
	}
	const descriptor = registry.operations[operation];
	if (!descriptor) {
		content.append(el('h2', translated('Advanced networking')));
		const list = el('dl');
		for (const name of ['ipv6allow', 'prefer_ipv4', 'ipv6dontcreatelocaldns', 'sharednet', 'ip_change_kill_states']) {
			list.append(el('dt', name), el('dd', state[name] ? 'Enabled' : 'Disabled'));
		}
		content.append(list);
		return;
	}
	settingsForm(content, {operation, descriptor, values: state, title: 'Advanced networking', submit: 'Save', api, signal, sections, accordion: 'system-advanced-network', collapse: true,
		saved: receipt => saved(receipt)});
	const form = content.querySelector('form');
	annotate(form, state);
	duidSwitch(form, state);
	nicLink(form);
}

export async function render(ctx) {
	await advancedNetworkPage(ctx.target, ctx.api, ctx.signal, receipt => ctx.reload(receipt.message));
}
