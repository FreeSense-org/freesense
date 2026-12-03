/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > Router Advertisement (pinned services_radvd.php): Router Mode with the pinned flag descriptions, priority, intervals and
// lifetimes, PREF64, additional RA subnets and the DNS configuration, then Apply (the firewall approval of the LAN source stays).
import {applyChanges} from '../shared/apply-changes.js';
import {settingsForm} from '../shared/settings-form.js';
import {banner, el, fieldHelp, tab, tabs} from '../shared/ui.js';
import {icon} from '../shared/icons.js';
import {message as translated} from '../shared/language.js';

const modes = {
	router: 'Router Only - RA Flags [none], Prefix Flags [router]',
	unmanaged: 'Unmanaged - RA Flags [none], Prefix Flags [onlink, auto, router]',
	managed: 'Managed - RA Flags [managed, other stateful], Prefix Flags [onlink, router]',
	assist: 'Assisted - RA Flags [managed, other stateful], Prefix Flags [onlink, auto, router]',
	stateless_dhcp: 'Stateless DHCP - RA Flags [other stateful], Prefix Flags [onlink, auto, router]',
	disabled: 'Disabled - RADVD will not be enabled on this interface.',
};
const priorities = {low: 'Low', normal: 'Normal', high: 'High'};

const sections = [
	{title: 'Router Advertisement', icon: 'router-advert', description: 'How the LAN tells hosts about this router and its prefix.',
		fields: ['mode', 'priority', 'validLifetime', 'preferredLifetime', 'minInterval', 'maxInterval', 'routerLifetime']},
	{title: 'NAT64 and RA Subnets', icon: 'ipv6', disclosure: true, description: 'A PREF64 option and further prefixes to advertise.',
		fields: ['pref64', 'pref64Prefix', 'pref64Lifetime', 'subnets']},
	{title: 'DNS Configuration', icon: 'dns', description: 'DNS servers and search domains sent in the advertisements.',
		fields: ['dnsEnabled', 'mirrorDhcp6', 'dns', 'domainSearchList']},
];

const notes = {
	mode: 'Select the Operating Mode for the Router Advertisement (RA) Daemon. Use "Router Only" to only advertise this router, "Unmanaged" for SLAAC, "Managed" or "Assisted" with the DHCPv6 Server, "Stateless DHCP" for SLAAC with DHCPv6 options.',
	priority: 'Select the Priority for the RA Daemon.',
	validLifetime: 'The length of time in seconds (relative to the time the packet is sent) that the prefix is valid. Default 86400.',
	preferredLifetime: 'The length of time in seconds that addresses generated from the prefix stay preferred. Default 14400.',
	minInterval: 'The minimum time allowed between sending unsolicited multicast router advertisements in seconds. Default 200.',
	maxInterval: 'The maximum time allowed between sending unsolicited multicast router advertisements in seconds. Default 600.',
	routerLifetime: 'The lifetime associated with the default router in seconds. Default 3 x Maximum RA Interval.',
	pref64Prefix: 'The NAT64 prefix to advertise. Leave empty for the well-known prefix 64:ff9b::/96.',
	pref64Lifetime: 'Lifetime of the NAT64 prefix in seconds (1 to 65528). Default 3 x Maximum RA Interval.',
	subnets: 'Subnets advertised in addition to the interface prefix, in CIDR notation.',
	dnsEnabled: 'Provide DNS Configuration via the RA Daemon (RDNSS and DNSSL options).',
	mirrorDhcp6: 'Use the same DNS servers and domain as the DHCPv6 Server of this interface.',
	dns: 'Leave blank to use this interface when the DNS Resolver is enabled, else the servers in System > General Setup.',
	domainSearchList: 'The RA server can optionally provide a domain search list. Use the semicolon character as separator.',
};

export async function routerAdvertisementPage(target, api, signal, facts, refresh) {
	// One tab per interface with IPv6 (pinned services_radvd.php?if=); the LAN keeps /services/router-advertisement/lan.
	const role = (location.pathname.match(/\/services\/router-advertisement\/((?:lan|opt[1-9][0-9]*))$/) ?? [null, 'lan'])[1];
	const [current, forms] = await Promise.all([
		api.request('/api/v1/services/router-advertisement/' + role, {signal}), api.request('/api/v1/forms', {signal})
	]);
	if (signal.aborted) return;
	const strip = tabs('Router Advertisements');
	for (const row of current.interfaces ?? []) {
		const link = tab(row.label, '/services/router-advertisement/' + row.interface);
		const glyph = icon(row.interface === 'lan' ? 'lan' : 'network');
		glyph.classList.add('fs-tab-icon');
		link.prepend(glyph);
		link.dataset.page = '';
		if (row.interface === role) link.setAttribute('aria-current', 'page');
		strip.append(link);
	}
	// The page tab strip may already list the interfaces; a second, identical strip is never drawn (no nested tabs).
	if (!document.querySelector('[data-page-tabs] a[href="/services/router-advertisement/' + role + '"]')) target.append(strip);
	const label = (current.interfaces ?? []).find(row => row.interface === role)?.label ?? role.toUpperCase();
	const section = el('section');
	section.append(el('h2', label));
	const values = [['Service', translated({running: 'Running', stopped: 'Stopped', unavailable: 'Unavailable'}[current.service] ?? 'Unavailable')],
		['Interface', current.device ?? translated('Unassigned')], ['Prefix', current.network === 'dynamic' ? translated('Tracked (delegated /64)') : current.network ?? translated('Unconfigured')]];
	if (current.source) values.push(['Saved advertisement source', current.source]);
	const save = forms.operations?.saveRouterAdvertisement;
	if (!save) {
		values.push(['Router Mode', translated(modes[current.mode])], ['Router Priority', translated(priorities[current.priority])]);
		// Read-only accounts still see the advertised DNS servers (the editor shows them as rows).
		if ((current.dns ?? []).length) values.push(['DNS Servers', current.dns.join(', ')]);
	}
	section.append(facts(values));
	if (current.imported) {
		section.append(banner('These settings come from the imported configuration. Save and apply them to start advertising.', null, 'info'));
	} else if (current.mode !== 'disabled' && !current.bindingValid) {
		section.append(el('p', translated('The saved LAN binding has changed. Check the IPv6 configuration and save the advertisement settings again.')));
	} else if (!current.network) {
		section.append(el('p', translated('Configure static IPv6 or a LAN that tracks a DHCPv6 WAN before enabling advertisements.')));
	} else if (current.mode !== 'disabled' && current.service === 'stopped') {
		section.append(el('p', translated('The saved settings are inactive. Apply the firewall changes above, then apply the advertisements.')));
	} else if (current.mode === 'disabled' && current.service === 'running') {
		section.append(el('p', translated('Apply Disabled before removing the firewall permission so clients can receive the final withdrawal.')));
	}
	target.append(section);
	applyChanges(target, {operations: forms.operations, operation: 'applyFirewallRules', api, signal}).catch(() => {});
	if (save) {
		settingsForm(target, {operation: 'saveRouterAdvertisement', descriptor: {...save, choiceLabels: {mode: modes, priority: priorities},
			fields: {...save.fields, subnets: save.fields.subnets ? {...save.fields.subnets, help: notes.subnets} : undefined,
				dns: {...save.fields.dns, help: notes.dns}}}, values: {...current, interface: role}, title: 'Router Advertisement settings', submit: 'Save', api, signal,
			sections, accordion: 'router-advertisement', alwaysSubmit: Object.keys(save.fields), saved: () => refresh('Advertisement settings saved.')});
		const form = target.lastElementChild.querySelector('form');
		const pick = form.querySelector('[name="interface"], [data-computed="interface"]')?.closest('[data-field]');
		if (pick) pick.hidden = true;
		for (const [name, text] of Object.entries(notes)) {
			const control = form.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');
			if (!control || control.matches('[data-repeat]')) continue;
			const row = control.closest('[data-field]');
			if (row) fieldHelp(row, text);
		}
	}
	const apply = forms.operations?.applyRouterAdvertisement;
	if (apply) {
		settingsForm(target, {operation: 'applyRouterAdvertisement', descriptor: apply, values: {revision: current.applyRevision ?? current.revision},
			title: 'Apply saved settings', submit: 'Apply', api, signal, saved: () => refresh('Advertisement settings applied.')});
		if (current.mode !== 'disabled' && current.service !== 'stopped') {
			target.lastElementChild.append(el('p', translated('Apply the firewall changes above before applying the advertisements.')));
		}
	}
}
