/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > Setup Guide (the 1.2 setup wizard): one question group per step, per-field errors from the settings' owners before
// Next, a review of every change and a finish page. Nothing is saved until Finish.
import {registerForm, showErrors} from '../shared/commands.js';
import {message as t, serverMessage} from '../shared/language.js';
import {icon} from '../shared/icons.js';
import {banner, button, choiceCards, el, errorOutput, inputGroup, labeled, control, panel, revealable, stepper} from '../shared/ui.js';

const PAGE = '/system/setup-guide';
// `check` is the server step that validates the answers of a step.
const ALL_STEPS = [
	{id: 'welcome', name: 'Welcome', icon: 'welcome', title: 'Welcome to FreeSense',
		lead: 'A few questions set up the firewall. Nothing is saved until you finish.'},
	{id: 'basics', check: 'basics', name: 'Name and DNS', icon: 'identity-name', title: 'Name and DNS',
		lead: 'What the firewall is called, and which DNS servers it asks.'},
	{id: 'time', check: 'time', name: 'Time', icon: 'time', title: 'Time', lead: 'Correct time matters for logs, certificates and VPNs.'},
	{id: 'wan', check: 'wan', mode: 'router', name: 'WAN', icon: 'wan', title: 'Internet connection (WAN)', lead: 'Choose how your provider gives this firewall its address.'},
	{id: 'lan', check: 'lan', mode: 'router', name: 'LAN', icon: 'lan', title: 'Local network (LAN)', lead: 'The address of the firewall inside your network, and its subnet.'},
	{id: 'network', check: 'wan', mode: 'appliance', name: 'Network', icon: 'network', title: 'Network connection',
		lead: 'The one port of this system: how it gets its address.'},
	{id: 'password', check: 'password', name: 'Password', icon: 'password', title: 'Administrator password',
		lead: 'This account signs in to the WebUI, the console and SSH.'},
	{id: 'review', check: 'review', name: 'Review', icon: 'review', title: 'Review your changes', lead: 'Finish saves these changes and puts them into effect.'},
];
const stepsFor = mode => ALL_STEPS.filter(step => !step.mode || step.mode === mode);
// The step that shows each answer, so a refusal from the server opens the right one.
const STEP_OF = field => /^(hostname|domain|dns_)/.test(field) ? 'basics' : /^time/.test(field) ? 'time' : /^(wan_|pppoe_|pptp_)/.test(field) ? 'wan'
	: /^lan_/.test(field) ? 'lan' : /^appliance_/.test(field) ? 'network' : /^password/.test(field) ? 'password' : field === 'mode' ? 'welcome' : null;
const WAN_TYPES = [
	{value: 'dhcp', label: 'DHCP', icon: 'automatic-address', description: 'Automatic. Usual for cable and many fibre providers.'},
	{value: 'static', label: 'Static', icon: 'static-address', description: 'A fixed address, mask and gateway from your provider.'},
	{value: 'pppoe', label: 'PPPoE', icon: 'ppp', description: 'User name and password. Usual for DSL.'},
	{value: 'pptp', label: 'PPTP', icon: 'tunnel', description: 'A PPTP connection with user name and password.'},
];
const LABELS = {hostname: 'Hostname', domain: 'Domain', dns_primary: 'Primary DNS Server', dns_secondary: 'Secondary DNS Server',
	dns_allow_override: 'Override DNS', dns_resolution: 'DNS Resolution Behavior', timeserver: 'Time server hostname', timezone: 'Timezone',
	wan_type: 'Configuration Type', wan_mac: 'MAC Address', wan_mtu: 'MTU', wan_mss: 'MSS', wan_ip: 'IP Address', wan_subnet: 'Subnet Mask',
	wan_gateway: 'Upstream Gateway', wan_dhcphostname: 'DHCP Hostname', pppoe_username: 'PPPoE Username', pppoe_password: 'PPPoE Password',
	pppoe_service: 'PPPoE Service name', pppoe_ondemand: 'PPPoE Dial on demand', pppoe_idle: 'PPPoE Idle timeout', pptp_username: 'PPTP Username',
	pptp_password: 'PPTP Password', pptp_localip: 'PPTP Local IP Address', pptp_localsubnet: 'PPTP Local Subnet', pptp_remoteip: 'PPTP Remote IP Address',
	pptp_ondemand: 'PPTP Dial on demand', pptp_idle: 'PPTP Idle timeout', wan_blockpriv: 'Block private networks',
	wan_blockbogons: 'Block bogon networks', lan_type: 'IPv4 Configuration Type', lan_ip: 'LAN IP Address', lan_subnet: 'Subnet Mask',
	appliance_device: 'Network port', appliance_type: 'IPv4 Configuration Type', appliance_ip: 'IP Address', appliance_subnet: 'Subnet Mask',
	appliance_gateway: 'Upstream Gateway', password: 'Password'};
const GROUPS = {
	basics: ['hostname', 'domain', 'dns_resolution', 'dns_primary', 'dns_secondary', 'dns_allow_override'],
	time: ['timeserver', 'timezone'],
	wan: ['wan_type', 'wan_ip', 'wan_subnet', 'wan_gateway', 'wan_dhcphostname', 'pppoe_username', 'pppoe_password', 'pppoe_service',
		'pppoe_ondemand', 'pppoe_idle', 'pptp_username', 'pptp_password', 'pptp_localip', 'pptp_localsubnet', 'pptp_remoteip', 'pptp_ondemand',
		'pptp_idle', 'wan_mac', 'wan_mtu', 'wan_mss', 'wan_blockpriv', 'wan_blockbogons'],
	lan: ['lan_type', 'lan_ip', 'lan_subnet'],
	network: ['appliance_device', 'appliance_type', 'appliance_ip', 'appliance_subnet', 'appliance_gateway'],
	password: ['password'],
};
// Fields that only one connection type asks about.
const FOR_TYPE = field => field.startsWith('pppoe_') ? 'pppoe' : field.startsWith('pptp_') ? 'pptp' : field === 'wan_dhcphostname' ? 'dhcp'
	: ['wan_ip', 'wan_subnet', 'wan_gateway'].includes(field) ? 'static' : null;

function typeLabel(type) {
	return WAN_TYPES.find(item => item.value === type)?.label ?? t('Keep as it is');
}

function link(label, href, {external = false, primary = false} = {}) {
	const anchor = el('a', label);
	anchor.href = href;
	anchor.className = primary ? 'btn-solid theme-primary' : 'btn-outline theme-secondary';
	if (external) { anchor.target = '_blank'; anchor.rel = 'noopener noreferrer'; }
	else anchor.dataset.page = '';
	return anchor;
}

// The card of one step: icon, heading and one line; a body; one right-aligned button row with the primary action last.
function card(iconName, title, lead) {
	const box = el('div');
	box.dataset.guideCard = '';
	const head = el('div');
	head.dataset.guideHead = '';
	const hero = el('span');
	hero.dataset.guideHero = '';
	hero.append(icon(iconName));
	const words = el('div');
	const heading = el('h2', title);
	heading.tabIndex = -1;
	words.append(heading, el('p', lead));
	head.append(hero, words);
	const body = el('div');
	body.dataset.guideBody = '';
	const bar = el('div');
	bar.dataset.formActions = '';
	bar.dataset.bare = '';
	box.append(head, body);
	return {box, heading, body, bar};
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [data, registry] = await Promise.all([api.request('/api/v1' + PAGE, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const forms = registry.operations;
	// Refresh redraws the page, which would throw the answers away.
	ctx.hideRefresh();
	const root = el('div');
	root.dataset.guide = '';
	target.append(root);
	if (data.guard?.armed) {
		confirmView(ctx, root, data, forms);
		return;
	}
	guide(ctx, root, data, forms);
}

// After the restart at a new management address: keep it, or let the timer bring the previous one back.
function confirmView(ctx, root, data, forms) {
	const view = card('lan', t('Keep the new address?'), t('You reached the firewall after the address change.'));
	view.body.append(el('p', t('Without confirmation the previous network settings return and the firewall restarts.')));
	view.body.append(banner(t('About {minutes} minutes are left.', {minutes: Math.max(1, Math.ceil(data.guard.seconds / 60))}), undefined, 'warn'));
	const problem = errorOutput();
	problem.removeAttribute('data-form-error');
	const keep = button(t('Keep these settings'), async () => {
		keep.disabled = true;
		try {
			const descriptor = forms.confirmSetupGuide;
			await ctx.api.request(descriptor.path, {method: descriptor.method, command: 'confirmSetupGuide', body: {}, signal: ctx.signal});
			if (!ctx.signal.aborted) await ctx.navigate('/', t('The new management address is kept.'));
		} catch (error) {
			keep.disabled = false;
			problem.textContent = serverMessage(error.message);
		}
	}, '');
	view.bar.append(keep);
	view.box.append(problem, view.bar);
	root.append(view.box);
}

function guide(ctx, root, data, forms) {
	const {api, signal} = ctx;
	const checkDescriptor = forms.checkSetupGuide;
	const saved = data.answers;
	const state = {...saved, password: '', password_confirm: ''};
	let steps = stepsFor(state.mode);
	let step = 0;
	let outcome = null;
	let restartNow = true;

	const nav = el('div');
	const form = el('form');
	root.append(nav);
	if (data.guard) {
		root.append(banner(t('A new LAN address is saved and takes effect at the next restart. Then sign in at {url} and confirm it.',
			{url: data.guard.newUrl ?? ''}), undefined, 'warn'));
	}
	root.append(form);

	// ---- controls: each writes into `state`; `data-computed` lets the shared client place the server's field error -------------
	const finishRow = (box, name, input, help) => {
		const row = input.closest('[data-field]');
		if (help) {
			const line = el('p', help);
			line.className = 'form-text';
			row.append(line);
		}
		row.append(errorOutput(name));
		return input;
	};
	const bind = (input, name) => {
		input.dataset.computed = name;
		const read = () => { state[name] = input.type === 'checkbox' ? input.checked : input.value; };
		input.addEventListener('input', read);
		input.addEventListener('change', read);
	};
	const textField = (box, name, label, {help, max, placeholder, numeric, autocomplete = 'off'} = {}) => {
		const input = el('input');
		input.value = state[name];
		if (max) input.maxLength = max;
		if (placeholder) input.placeholder = placeholder;
		if (numeric) input.inputMode = 'numeric';
		input.autocomplete = autocomplete;
		input.spellcheck = false;
		bind(input, name);
		labeled(box, t(label), input);
		return finishRow(box, name, input, help && t(help));
	};
	const secretField = (box, name, label, help) => {
		const input = el('input');
		input.value = state[name];
		input.maxLength = checkDescriptor.fields[name].maxBytes;
		input.autocomplete = 'new-password';
		bind(input, name);
		labeled(box, t(label), input);
		const row = input.closest('[data-field]');
		row.append(revealable(input));
		return finishRow(box, name, input, help && t(help));
	};
	const selectField = (box, name, label, options, help) => {
		const input = el('select');
		for (const [value, text] of options) input.add(new Option(text, value));
		input.value = state[name];
		bind(input, name);
		labeled(box, t(label), input);
		return finishRow(box, name, input, help && t(help));
	};
	const checkField = (box, name, label, help) => {
		const input = el('input');
		input.type = 'checkbox';
		input.checked = state[name];
		bind(input, name);
		labeled(box, t(label), input);
		return finishRow(box, name, input, help && t(help));
	};
	const addressField = (box, name, prefixName, label, help) => {
		const address = el('input');
		address.value = state[name];
		address.maxLength = 15;
		address.inputMode = 'decimal';
		address.spellcheck = false;
		bind(address, name);
		const prefix = el('select');
		for (const bits of checkDescriptor.fields[prefixName].choices) prefix.add(new Option('/' + bits, bits));
		prefix.value = state[prefixName];
		prefix.setAttribute('aria-label', t('Subnet Mask'));
		bind(prefix, prefixName);
		labeled(box, t(label), address);
		const row = address.closest('[data-field]');
		row.append(inputGroup(address, control(prefix)));
		finishRow(box, name, address, help && t(help));
		row.append(errorOutput(prefixName));
	};

	// ---- steps ----------------------------------------------------------------------------------------------------------------
	const draw = {
		welcome(body) {
			body.append(choiceCards({name: 'mode', legend: t('How is this system used?'), value: state.mode,
				onChange: value => {
					state.mode = value;
					steps = stepsFor(value);
					drawSteps();
				},
				options: [
					{value: 'router', label: t('Router / firewall'), icon: 'router', disabled: data.facts.single,
						description: t(data.facts.single ? 'Needs a second port: assign a LAN under Interfaces > Assignments first.'
							: 'Between the internet (WAN) and your network (LAN).')},
					{value: 'appliance', label: t('Single-interface appliance'), icon: 'appliance',
						description: t('One network port inside a network: proxy, DNS, VPN or other services.')},
				]}), errorOutput('mode'));
			body.append(el('p', t('FreeSense is a free, community-maintained fork of pfSense® CE.')));
			const community = el('p', t('Questions and bug reports are welcome on GitHub; the full source is there too.'));
			const links = el('div');
			links.className = 'd-flex flex-wrap gap-3';
			links.append(link(t('Learn more'), 'https://github.com/FreeSense-org/freesense', {external: true}),
				link(t('GitHub Discussions'), 'https://github.com/FreeSense-org/freesense/discussions', {external: true}));
			body.append(community, links);
		},
		basics(body) {
			const name = panel(t('System'), false, {icon: 'identity-name'});
			textField(name, 'hostname', 'Hostname', {max: 63, placeholder: 'firewall', help: 'Name of the firewall host, without domain part.'});
			textField(name, 'domain', 'Domain', {max: 253, placeholder: 'home.arpa', help: "Do not use '.local' as the last part; mDNS uses it."});
			const dns = panel(t('DNS'), false, {icon: 'dns'});
			selectField(dns, 'dns_resolution', 'DNS Resolution Behavior', Object.entries(data.resolutions).map(([value, label]) => [value, t(label)]));
			textField(dns, 'dns_primary', 'Primary DNS Server', {max: 45, placeholder: '9.9.9.9', help: 'Leave empty to use the DNS Resolver alone.'});
			textField(dns, 'dns_secondary', 'Secondary DNS Server', {max: 45});
			checkField(dns, 'dns_allow_override', 'Override DNS', 'Allow DNS servers to be overridden by DHCP/PPP on WAN.');
			const note = el('p', t('The DNS Resolver asks the root servers itself. For these servers, enable DNS Query Forwarding on Services > DNS Resolver.'));
			note.className = 'form-text';
			body.append(name, dns, note);
		},
		time(body) {
			const box = panel(t('Time'), false, {icon: 'time'});
			textField(box, 'timeserver', 'Time server hostname', {max: 2048, help: 'Host names or addresses; separate several with spaces.'});
			const zone = selectField(box, 'timezone', 'Timezone', data.timezones.map(item => [item.value, item.label]));
			const local = Intl.DateTimeFormat().resolvedOptions().timeZone;
			if (local && local !== state.timezone && data.timezones.some(item => item.value === local)) {
				const use = button(t('Use {zone} (this computer)', {zone: local}), () => {
					zone.value = local;
					zone.dispatchEvent(new Event('change', {bubbles: true}));
					use.hidden = true;
				});
				use.className += ' align-self-start';
				zone.closest('[data-field]').append(use);
			}
			body.append(box);
		},
		wan(body) {
			if (!data.facts.hasWan) {
				body.append(banner(t('No WAN interface is assigned. Assign one under Interfaces > Assignments.')));
				return;
			}
			const types = saved.wan_type === 'keep' ? [...WAN_TYPES, {value: 'keep', label: t('Keep as it is'), icon: 'check',
				description: t('The current connection type stays.')}] : WAN_TYPES;
			const fields = el('div');
			fields.dataset.guideBody = '';
			const typed = () => {
				fields.replaceChildren();
				const type = state.wan_type;
				if (type === 'static') {
					const box = panel(t('Static IP Configuration'), false, {icon: 'static-address'});
					addressField(box, 'wan_ip', 'wan_subnet', 'IP Address');
					textField(box, 'wan_gateway', 'Upstream Gateway', {max: 15, help: 'The router of your provider, inside the same subnet.'});
					fields.append(box);
				} else if (type === 'dhcp') {
					const box = panel(t('DHCP client configuration'), false, {icon: 'dhcp'});
					textField(box, 'wan_dhcphostname', 'DHCP Hostname', {max: 253, help: 'Usually empty. Some providers use it to identify you.'});
					fields.append(box);
				} else if (type === 'pppoe' || type === 'pptp') {
					const name = type === 'pppoe' ? 'PPPoE' : 'PPTP';
					const box = panel(t(name + ' configuration'), false, {icon: 'ppp'});
					textField(box, type + '_username', name + ' Username', {max: 128});
					secretField(box, type + '_password', name + ' Password',
						data.facts[type + 'Stored'] ? 'Stored. Leave empty to keep it.' : undefined);
					if (type === 'pppoe') textField(box, 'pppoe_service', 'PPPoE Service name', {max: 128, help: 'Hint: this field can usually be left empty'});
					else {
						addressField(box, 'pptp_localip', 'pptp_localsubnet', 'PPTP Local IP Address');
						textField(box, 'pptp_remoteip', 'PPTP Remote IP Address', {max: 253});
					}
					checkField(box, type + '_ondemand', name + ' Dial on demand', 'Connect only when traffic needs it.');
					textField(box, type + '_idle', name + ' Idle timeout', {max: 10, numeric: true,
						help: 'Seconds without traffic before disconnecting; 0 never disconnects.'});
					fields.append(box);
				}
			};
			body.append(choiceCards({name: 'wan_type', legend: t('Configuration Type'), value: state.wan_type,
				options: types.map(item => ({...item, label: item.value === 'static' ? t('Static') : item.label, description: t(item.description)})),
				onChange: value => { state.wan_type = value; typed(); }}), errorOutput('wan_type'), fields);
			typed();
			const reserved = panel(t('Reserved Networks'), false, {icon: 'packet-filter'});
			checkField(reserved, 'wan_blockpriv', 'Block private networks',
				'Block private and loopback sources on WAN. Turn off only when the WAN itself is a private network.');
			checkField(reserved, 'wan_blockbogons', 'Block bogon networks', 'Block reserved and unassigned source addresses on WAN.');
			const advanced = panel(t('Advanced'), true, {icon: 'sliders', description: t('MAC address, MTU and MSS. Usually empty.')});
			textField(advanced, 'wan_mac', 'MAC Address', {max: 17, placeholder: 'xx:xx:xx:xx:xx:xx', help: "Only to imitate another device's address."});
			textField(advanced, 'wan_mtu', 'MTU', {max: 5, numeric: true, help: 'Empty means 1492 for PPPoE and 1500 otherwise.'});
			textField(advanced, 'wan_mss', 'MSS', {max: 5, numeric: true, help: 'Clamps TCP to this value minus 40. Usually the same as the MTU.'});
			advanced.open = Boolean(state.wan_mac || state.wan_mtu || state.wan_mss);
			body.append(reserved, advanced);
		},
		lan(body) {
			if (!data.facts.hasLan) {
				body.append(banner(t('No LAN interface is assigned. Assign one under Interfaces > Assignments.')));
				return;
			}
			const box = panel(t('LAN'), false, {icon: 'lan'});
			const types = [['static', t('Static')], ['dhcp', 'DHCP']];
			if (saved.lan_type === 'keep') types.push(['keep', t('Keep as it is')]);
			const type = selectField(box, 'lan_type', 'IPv4 Configuration Type', types, 'Use DHCP only when another server gives this port its address.');
			addressField(box, 'lan_ip', 'lan_subnet', 'LAN IP Address', 'The DHCP range moves with the network when needed.');
			const address = box.querySelector('[data-computed="lan_ip"]').closest('[data-field]');
			const show = () => { address.hidden = type.value !== 'static'; };
			type.addEventListener('change', show);
			show();
			body.append(box, banner(t('A new address takes effect after a restart, and you sign in again at that address.')));
		},
		network(body) {
			const fields = el('div');
			fields.dataset.guideBody = '';
			const typed = () => {
				fields.replaceChildren();
				const box = panel(t('Network'), false, {icon: 'network'});
				selectField(box, 'appliance_device', 'Network port', data.facts.ports.map(name => [name, name]),
					data.facts.single ? undefined : 'The port that stays. Take the one you are connected through.');
				if (data.facts.single) box.querySelector('[data-computed="appliance_device"]').disabled = true;
				if (state.appliance_type === 'static') {
					addressField(box, 'appliance_ip', 'appliance_subnet', 'IP Address');
					textField(box, 'appliance_gateway', 'Upstream Gateway', {max: 15, help: 'The router of this network. Empty means no internet access.'});
				}
				fields.append(box);
			};
			body.append(choiceCards({name: 'appliance_type', legend: t('IPv4 Configuration Type'), value: state.appliance_type,
				options: [
					{value: 'dhcp', label: 'DHCP', icon: 'automatic-address', description: t('The network gives this system its address.')},
					{value: 'static', label: t('Static'), icon: 'static-address', description: t('A fixed address inside the network.')},
				],
				onChange: value => { state.appliance_type = value; typed(); }}), errorOutput('appliance_type'), fields);
			typed();
			body.append(banner(t('The WebUI and SSH accept connections from these networks only: {networks}', {networks: data.facts.sources.join(', ')})));
		},
		password(body) {
			const box = panel(t('Password'), false, {icon: 'password'});
			const name = el('input');
			name.value = data.facts.administrator;
			name.readOnly = true;
			name.autocomplete = 'username';
			labeled(box, t('Username'), name);
			secretField(box, 'password', 'New admin Password', t('At least 8 characters. Leave both fields empty to keep the current password.'));
			secretField(box, 'password_confirm', 'Confirm admin Password');
			body.append(box);
		},
		review(body) {
			body.append(changes());
			if (outcome.drafts) {
				body.append(banner(t('Firewall changes that were saved but never applied are loaded together with these network settings. Check them under Firewall before you finish.'),
					undefined, 'warn'));
			}
			if (state.mode === 'appliance' && data.facts.removes.length) {
				const box = panel(t('Removed by this change'), false, {icon: 'delete'});
				const list = el('ul');
				for (const line of data.facts.removes) list.append(el('li', serverMessage(line)));
				list.className = 'mb-0';
				const frame = el('div');
				frame.className = 'p-5';
				frame.append(list);
				box.append(frame);
				const input = el('input');
				input.type = 'checkbox';
				input.dataset.computed = 'confirm_removal';
				input.checked = state.confirm_removal;
				input.addEventListener('change', () => { state.confirm_removal = input.checked; });
				labeled(box, t('Remove the listed settings'), input, {pick: true});
				input.closest('[data-field]').append(errorOutput('confirm_removal'));
				body.append(box);
			}
			if (outcome.moves) {
				const note = el('div');
				note.dataset.banner = 'warn';
				note.setAttribute('role', 'status');
				const words = el('div');
				const address = el('p', outcome.url ?? t('The address your DHCP server gives it. The console shows it.'));
				address.dataset.guideAddress = '';
				words.append(el('p', t('After the restart, sign in at:')), address,
					el('p', t('Your browser will warn about a new certificate. The console shows its fingerprint.')),
					el('p', t('Sign in there and keep the settings within 15 minutes of the restart, or the old ones return.')));
				note.append(words);
				body.append(note);
			}
			if (outcome.restart) {
				const box = panel(t('Restart'), false, {icon: 'refresh'});
				const input = el('input');
				input.type = 'checkbox';
				input.checked = restartNow;
				input.addEventListener('change', () => { restartNow = input.checked; });
				labeled(box, t('Restart the firewall now'), input);
				const line = el('p', t('Some of these changes take effect only after a restart.'));
				line.className = 'form-text';
				input.closest('[data-field]').append(line);
				body.append(box);
			}
			body.append(errorOutput('revision'), errorOutput('restart'));
		},
	};

	// ---- review ---------------------------------------------------------------------------------------------------------------
	const shown = (field, value) => {
		if (field === 'wan_type') return typeLabel(value);
		if (field === 'lan_type' || field === 'appliance_type') return value === 'dhcp' ? 'DHCP' : value === 'static' ? t('Static') : t('Keep as it is');
		if (field === 'dns_resolution') return t(data.resolutions[value] ?? value);
		if (field.endsWith('subnet')) return '/' + value;
		if (typeof value === 'boolean') return value ? t('Yes') : t('No');
		return value === '' ? t('(empty)') : value;
	};
	const changed = field => {
		if (field === 'password') return state.password !== '';
		if (['appliance_ip', 'appliance_subnet', 'appliance_gateway'].includes(field) && state.appliance_type !== 'static') return false;
		if (['lan_ip', 'lan_subnet'].includes(field) && state.lan_type !== 'static') return false;
		const only = FOR_TYPE(field);
		if (only !== null) {
			if (state.wan_type !== only) return false;
			if (field === 'pptp_localsubnet' && state.pptp_localip === '') return false;
		}
		if (field.endsWith('_password')) return state[field] !== '';
		return state[field] !== saved[field];
	};
	const changes = () => {
		const list = el('ul');
		list.dataset.guideChanges = '';
		for (const [id, fields] of Object.entries(GROUPS)) {
			const index = steps.findIndex(item => item.id === id);
			if (index === -1) continue;
			const row = el('li');
			const glyph = icon(steps[index].icon);
			glyph.dataset.guideSectionIcon = '';
			const words = el('div');
			words.append(el('h3', t(steps[index].name)));
			// A router that becomes an appliance changes its network even with the prefilled answers.
			const differences = fields.filter(id === 'network' && !data.facts.single
				? field => !['appliance_ip', 'appliance_subnet', 'appliance_gateway'].includes(field) || state.appliance_type === 'static' : changed);
			if (differences.length === 0) words.append(el('p', t('No change.')));
			else {
				const values = el('dl');
				for (const field of differences) {
					const secret = field === 'password' || field.endsWith('_password');
					values.append(el('dt', t(LABELS[field])), el('dd', secret ? t('Will be changed')
						: saved[field] === state[field] ? shown(field, state[field]) : t('{old} → {new}', {old: shown(field, saved[field]), new: shown(field, state[field])})));
				}
				words.append(values);
			}
			const edit = button(t('Change'), () => go(index));
			edit.setAttribute('aria-label', t('Change') + ': ' + t(steps[index].name));
			row.append(glyph, words, edit);
			list.append(row);
		}
		return list;
	};

	// ---- frame ----------------------------------------------------------------------------------------------------------------
	const drawSteps = () => nav.replaceChildren(stepper(steps.map(item => ({label: t(item.name), icon: item.icon})), step, {label: t('Setup steps'), go}));
	const go = (index, focus = true) => {
		step = index;
		const spec = steps[step];
		drawSteps();
		const view = card(spec.icon, t(spec.title), t(spec.lead));
		draw[spec.id](view.body);
		const problem = errorOutput();
		const leave = button(data.pending ? t('Skip setup') : t('Cancel'), skip);
		const back = button(t('Back'), () => go(step - 1));
		back.hidden = step === 0;
		const next = el('button', spec.id === 'review' ? t('Finish') : t('Next'));
		next.type = 'submit';
		next.className = 'btn-solid theme-primary';
		for (const item of [leave, back]) item.classList.remove('btn-sm');
		view.bar.append(leave, back, next);
		view.box.append(problem, view.bar);
		form.replaceChildren(view.box);
		if (focus) view.heading.focus();
	};

	const skip = async () => {
		if (!data.pending) return ctx.navigate('/');
		const descriptor = forms.skipSetupGuide;
		try {
			await api.request(descriptor.path, {method: descriptor.method, command: 'skipSetupGuide', body: {}, signal});
			if (!signal.aborted) await ctx.navigate('/', t('Setup Guide skipped. Run it again from the System menu at any time.'));
		} catch (error) {
			if (!signal.aborted) showErrors(form, error);
		}
	};

	const answers = () => Object.fromEntries(Object.keys(checkDescriptor.fields).filter(name => name !== 'step').map(name => [name, state[name]]));
	const check = (name, values) => api.request(checkDescriptor.path,
		{method: checkDescriptor.method, command: 'checkSetupGuide', body: {...values, step: name}, signal});

	// A refusal about an earlier answer opens that step with the message beside the field.
	const refused = error => {
		const field = Object.keys(error.fields ?? {})[0];
		const at = field ? steps.findIndex(item => item.id === STEP_OF(field)) : -1;
		if (at === -1 || at === step) throw error;
		go(at, false);
		showErrors(form, error);
		form.querySelector('[data-computed="' + CSS.escape(field) + '"]')?.focus();
	};

	const submit = async values => {
		const id = steps[step].id;
		try {
			if (id === 'welcome') return go(1);
			delete values.step;
			if (id !== 'review') {
				await check(steps[step].check, values);
				if (steps[step + 1].id === 'review') outcome = await check('review', values);
				if (!signal.aborted) go(step + 1);
				return;
			}
			const descriptor = forms.finishSetupGuide;
			const result = await api.request(descriptor.path, {method: descriptor.method, command: 'finishSetupGuide',
				body: {...values, revision: data.revision, restart: Boolean(outcome.restart && restartNow)}, signal});
			state.password = state.password_confirm = state.pppoe_password = state.pptp_password = '';
			if (!signal.aborted) finished(ctx, root, result);
		} catch (error) {
			if (!signal.aborted) refused(error);
		}
	};

	const computed = Object.fromEntries(Object.keys(checkDescriptor.fields).map(name => [name,
		name === 'step' ? () => steps[step].check ?? 'basics' : () => answers()[name]]));
	go(0, false);
	// Registered after the first step is drawn: the shared client enables its submit button.
	registerForm(form, {descriptor: checkDescriptor, signal, computed, execute: submit});
}

function finished(ctx, root, result) {
	const failed = result.steps.filter(item => !item.ok);
	const view = card('finish', failed.length ? t('Saved, with a problem') : t('Your firewall is configured'),
		result.changed.length ? t('Your answers are saved.') : t('Nothing had to be changed.'));
	for (const item of failed) view.body.append(banner(serverMessage(item.detail), undefined, 'error'));
	if (!failed.length && !result.restart) view.body.append(banner(t('The settings are in effect.'), undefined, 'success'));
	if (result.restarting) view.body.append(banner(t('The firewall restarts now. This takes a few minutes.'), undefined, 'warn'));
	else if (result.restart) view.body.append(banner(t('Restart the firewall to put the changes into effect.'), undefined, 'warn'));
	if (result.moves) {
		const address = el('p', result.url ?? t('The address your DHCP server gives it. The console shows it.'));
		address.dataset.guideAddress = '';
		view.body.append(el('p', t('Next, connect to the firewall at:')), address,
			el('p', t('Renew the address of your computer if the network changed, then sign in and keep the settings.')),
			el('p', t('Without confirmation within {minutes} minutes of the restart, the previous address returns.', {minutes: result.minutes})));
	}
	view.body.append(el('p', t('Keeping the software up to date is one of the most important things for the security of your network.')));
	const resources = el('div');
	resources.className = 'd-flex flex-wrap gap-3';
	if (!result.moves && !result.restarting) resources.append(link(t('Check for updates'), '/system/update'));
	resources.append(link(t('GitHub Discussions'), 'https://github.com/FreeSense-org/freesense/discussions', {external: true}),
		link(t('FreeSense on GitHub'), 'https://github.com/FreeSense-org/freesense', {external: true}));
	view.body.append(resources);
	if (result.moves && result.url?.startsWith('https://')) {
		const open = link(t('Open the new address'), result.url, {primary: true, external: true});
		delete open.dataset.page;
		view.bar.append(open);
	} else if (!result.restarting) view.bar.append(link(t('Open the dashboard'), '/', {primary: true}));
	if (view.bar.childElementCount) view.box.append(view.bar);
	root.replaceChildren(view.box);
	view.heading.focus();
}
