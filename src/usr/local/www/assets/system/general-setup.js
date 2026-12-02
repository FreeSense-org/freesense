/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > General Setup. One descriptor-driven form (settingsForm) with two page-specific editors: the repeatable DNS server
// rows and the plain-text login message. Saving writes the configuration; the page then applies the saved settings and shows
// what was applied. Every control comes from shared/ui.js roles and the shared field types.
import {RequestError} from '../shared/commands.js';
import {buildField, fieldType} from '../shared/field-types.js';
import {settingsForm} from '../shared/settings-form.js';
import {button, choices, el, fieldset, hint, iconButton, labeled, repeater, repeatRow} from '../shared/ui.js';
import {message as translated} from '../shared/language.js';

const operation = 'saveGeneralSetup';
const errorId = operation + '-dns_servers-error';

const sections = [
	{title: 'System', fields: ['hostname', 'domain']},
	{title: 'DNS Server Settings', fields: ['dns_servers', 'dns_allow_override', 'dns_resolution']},
	{title: 'Localization', fields: ['timezone', 'timeservers', 'language']},
	{title: 'webConfigurator', fields: ['interfaces_sort', 'require_state_filter', 'require_firewall_interface', 'row_order_dragging',
		'login_show_host', 'login_hide_version', 'login_message']},
];

// Help text sits under its field, as on the pinned page. Checkbox statements lead the text.
const help = {
	hostname: 'Name of the firewall host, without domain part.',
	domain: "Domain name for the firewall. Do not end the domain name with '.local' as the final part (Top Level Domain, TLD). " +
		"The 'local' TLD is widely used by mDNS (e.g. Avahi, Bonjour, Rendezvous, Airprint, Airplay) and some Windows systems and " +
		"networked devices. These will not network correctly if the router uses 'local' as its TLD. Alternatives such as " +
		"'home.arpa', 'local.lan', or 'mylocal' are safe.",
	dns_servers: 'Enter IP addresses to be used by the system for DNS resolution. These are also used for the DHCP service and ' +
		'for the DNS Resolver when it has DNS Query Forwarding enabled. The DNS Hostname is the optional name for TLS ' +
		'verification in the DNS Resolver. When using multiple WAN connections there should be at least one unique DNS server per gateway.',
	dns_allow_override: 'Allow DNS server list to be overridden by DHCP/PPP on WAN or remote VPN server. If this option is set, ' +
		'the firewall will use DNS servers assigned by a DHCP/PPP server on WAN or a remote VPN server for its own purposes ' +
		'(including the DNS Resolver). However, they will not be assigned to DHCP clients.',
	dns_resolution: 'By default the firewall will use local DNS service (127.0.0.1, the DNS Resolver) as the first DNS server when ' +
		'possible, and it will fall back to remote DNS servers otherwise. Use this option to choose alternate behaviors.',
	timezone: 'Select a geographic region name (Continent/Location) to determine the timezone for the firewall. Choose a special ' +
		'or "Etc" zone only in cases where the geographic zones do not properly handle the clock offset required for this firewall.',
	timeservers: 'Use a space to separate multiple hosts (only one required). Remember to set up at least one DNS server if a ' +
		'host name is entered here!',
	language: 'Choose the default language of the web interface.',
	interfaces_sort: 'Sort Alphabetically. If selected, lists of interfaces will be sorted by description, otherwise they are ' +
		'listed wan, lan, optn...',
	require_state_filter: 'Do not display state table without a filter. By default, the entire state table is displayed when ' +
		'entering Diagnostics > States. This option requires a filter to be entered before the states are displayed. Useful for ' +
		'systems with a large state table.',
	require_firewall_interface: 'Do not display firewall rules list without first selecting an interface. By default, the web ' +
		'interface displays firewall rules for the first enabled interface (e.g. WAN) when navigating to Firewall > Rules. This ' +
		'option requires the user to explicitly select an interface before any rules are displayed. This is useful for systems ' +
		'with a large number of rules on the first enabled interface, causing slowness when loading that page.',
	row_order_dragging: 'Disable dragging of firewall/NAT rules. Disables dragging rows to allow selecting and copying row ' +
		'contents and avoid accidental changes.',
	login_show_host: 'Show hostname on login banner.',
	login_hide_version: 'Hide the firmware version on the login page. The login page shows the installed FreeSense version ' +
		'unless this is checked.',
	login_message: 'Message to display on the login page, such as a warning or disclaimer. Plain text only.',
};

const placeholders = {hostname: 'FreeSense', domain: 'home.arpa, example.com, home, office, private, etc.'};

// The label that labeled() put around a control.
const caption = control => control.closest('[data-field]').querySelector('label');

// Rows of DNS server, optional DNS hostname and (with several gateways) gateway. Blank rows are ignored on save.
function dnsServersEditor(descriptor) {
	return (initial, spec) => {
		// Gateway names come from the saved routing configuration. The select appears when there is more than one to pick from.
		const labels = descriptor.choiceLabels?.gateway ?? {};
		const withGateway = Object.keys(labels).length > 2;
		const repeat = repeater('DNS Servers', {columns: ['Address', 'Hostname', ...(withGateway ? ['Gateway'] : [])], addLabel: 'Add DNS Server',
			addName: 'Add DNS Server', actionSlots: 1,
			activate: () => { if (rows.length < spec.maxItems) add({}); }});
		const {group, list} = repeat;
		group.dataset.computed = 'dns_servers';
		const rows = [];
		const addButton = repeat.add;
		const addressSpec = {type: 'string', format: 'ip'};
		const hostSpec = {type: 'string', format: 'hostname'};
		const report = message => { const output = document.getElementById(errorId); if (output) output.textContent = message; };

		function renumber() {
			rows.forEach((row, index) => {
				const number = index + 1;
				caption(row.address.inputs[0]).textContent = translated('DNS Server ') + number;
				caption(row.host.inputs[0]).textContent = translated('DNS Hostname ') + number;
				if (row.gateway) caption(row.gateway).textContent = translated('Gateway ') + number;
				row.remove.setAttribute('aria-label', translated('Delete DNS server ') + number);
				row.remove.title = translated('Delete DNS server ') + number;
				row.remove.hidden = rows.length < 2;
			});
			addButton.disabled = rows.length >= spec.maxItems;
		}

		function add(value) {
			const address = buildField(fieldType(addressSpec), addressSpec, value.address, {name: 'dns_servers', errorId, report});
			const host = buildField(fieldType(hostSpec), hostSpec, value.hostname, {name: 'dns_servers', errorId, report});
			const cells = el('div');
			labeled(cells, translated('DNS Server'), address.inputs[0]);
			labeled(cells, translated('DNS Hostname'), host.inputs[0]);
			let gateway = null;
			if (withGateway) {
				const known = Object.keys(labels);
				const stored = value.gateway ?? 'none';
				gateway = choices({choices: known.includes(stored) ? known : [...known, stored]}, stored, labels);
				labeled(cells, translated('Gateway'), gateway);
			}
			for (const label of cells.querySelectorAll('label')) label.classList.add('visually-hidden');
			const remove = iconButton('delete', 'Delete', () => {
				const at = rows.findIndex(row => row.container === container);
				if (rows.length < 2 || at < 0) return;
				rows.splice(at, 1);
				container.remove();
				renumber();
			}, 'danger');
			const container = repeatRow([...cells.children], remove);
			container.dataset.dnsServer = '';
			const row = {container, address, host, gateway, remove, kept: value.gateway ?? 'none'};
			rows.push(row);
			list.append(container);
			renumber();
		}

		for (const value of initial.length ? initial : [{}]) add(value);
		return {group, read: () => rows
			.map(row => {
				const entry = {address: row.address.read().trim(), gateway: row.gateway ? row.gateway.value : row.kept};
				const name = row.host.read().trim();
				if (name) entry.hostname = name;
				return entry;
			})
			.filter(entry => entry.address !== '')};
	};
}

// The pinned page takes the NTP servers as one space separated field.
function timeserversEditor() {
	return (initial, spec) => {
		const group = fieldset();
		group.dataset.computed = 'timeservers';
		const input = el('input');
		input.type = 'text'; input.autocomplete = 'off'; input.spellcheck = false; input.autocapitalize = 'none';
		input.value = Array.isArray(initial) ? initial.join(' ') : '';
		labeled(group, spec.label ?? 'Timeservers', input);
		return {group, read: () => input.value.split(/\s+/).filter(host => host !== '')};
	};
}

function messageEditor() {
	return (initial, spec) => {
		const group = fieldset();
		group.dataset.computed = 'login_message';
		const text = el('textarea');
		text.rows = 4;
		text.value = typeof initial === 'string' ? initial : '';
		labeled(group, spec.label ?? 'Login Message', text);
		return {group, read: () => text.value};
	};
}

function describe(form) {
	let serial = 0;
	for (const [name, text] of Object.entries(help)) {
		const target = form.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');
		if (!target) continue;
		const note = hint(text);
		note.id = 'general-setup-help-' + (++serial);
		// A single-field editor is a fieldset around its own row: the help follows that row, inside the input column.
		const anchor = target.closest('[data-field]') ?? (target.matches('fieldset') ? target.querySelector('[data-field]') : null) ?? target;
		anchor.after(note);
		(target.matches('fieldset') ? target.querySelector('input, select, textarea') ?? target : target)
			.setAttribute('aria-describedby', [target.getAttribute('aria-describedby'), note.id].filter(Boolean).join(' '));
	}
	for (const [name, text] of Object.entries(placeholders)) {
		const input = form.querySelector('[name="' + name + '"]');
		if (input) input.placeholder = text;
	}
}

const steps = {hostname: 'Host name', hosts: 'Hosts file', resolver: 'Resolver configuration', routes: 'DNS server routes',
	timezone: 'Timezone', ntp: 'Time servers'};

async function generalSetupPage(content, api, signal, saved) {
	const [state, registry] = await Promise.all([
		api.request('/api/v1/system/general', {signal}), api.request('/api/v1/forms', {signal}),
	]);
	if (signal.aborted) return;
	const save = registry.operations.saveGeneralSetup;
	const apply = registry.operations.applyGeneralSetup;
	if (!save) {
		const list = el('dl');
		list.append(el('dt', translated('Hostname')), el('dd', state.hostname), el('dt', translated('Domain')), el('dd', state.domain),
			el('dt', translated('DNS Servers')), el('dd', state.dns_servers.map(server => server.address).join(', ') || 'None'),
			el('dt', translated('Timezone')), el('dd', state.timezone), el('dt', translated('Timeservers')), el('dd', state.timeservers.join(' ')),
			el('dt', translated('Language')), el('dd', state.language));
		content.append(list);
		return;
	}
	for (const warning of state.warnings ?? []) content.append(hint(warning));
	settingsForm(content, {operation, descriptor: save, values: state, title: 'Settings', submit: 'Save', api, signal, sections, accordion: 'system-general', collapse: true,
		fieldEditors: {byName: {dns_servers: dnsServersEditor(save), timeservers: timeserversEditor(), login_message: messageEditor()}},
		async saved(receipt) {
			let result = {steps: []};
			if (apply) {
				try {
					result = await api.request(apply.path, {method: apply.method, command: 'applyGeneralSetup', body: {revision: receipt.revision}, signal});
				} catch (error) {
					// The settings are saved. Keep the form usable: a new save with these revisions applies them again.
					const revision = content.querySelector('input[name=revision]');
					if (revision) revision.value = receipt.revision;
					if (error instanceof RequestError) error.message = 'The settings were saved. ' + error.message;
					throw error;
				}
			}
			const applied = result.steps.map(step => steps[step.step] ?? step.step).join(', ');
			await saved(receipt, 'General Setup saved' + (applied ? ' and applied: ' + applied + '.' : '.')
				+ (receipt.warnings?.length ? ' ' + receipt.warnings.join(' ') : ''));
		}});
	describe(content.querySelector('form'));
}

export async function render(ctx) {
	await generalSetupPage(ctx.target, ctx.api, ctx.signal, async (receipt, message) => {
		if (receipt.browserTitle) ctx.setBrowserTitle(receipt.browserTitle);
		await ctx.reload(message ?? 'General Setup saved.');
	});
}
