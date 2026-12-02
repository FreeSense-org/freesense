/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > Advanced > Miscellaneous. One descriptor-driven form (settingsForm) in the pinned section order. Help sits under its
// field; a setting that is saved but not yet read by a service says so under its field. The proxy password is never shown: the
// page says whether one is saved, and the Include box replaces or (saved empty) removes it.
import {settingsForm} from '../shared/settings-form.js';
import {el, hint, note as noteLine, style} from '../shared/ui.js';
import {message as translated} from '../shared/language.js';

const operation = 'saveMiscSettings';

const sections = [
	{title: 'Proxy Support', fields: ['proxyurl', 'proxyport', 'proxyuser', 'proxypass']},
	{title: 'Load Balancing', fields: ['lb_use_sticky', 'srctrack']},
	{title: 'Schedules', fields: ['schedule_states']},
	{title: 'Gateway Monitoring', fields: ['remove_failover_states_default', 'keep_failover_states', 'gw_down_kill_states',
		'skip_rules_gw_down', 'dpinger_dont_add_static_routes']},
	{title: 'RAM Disk Settings (Reboot to Apply Changes)', fields: ['use_mfs_tmpvar', 'use_mfs_tmp_size', 'use_mfs_var_size', 'rrdbackup',
		'dhcpbackup', 'logsbackup']},
];

const help = {
	proxyurl: 'Hostname or IP address of the proxy server this system uses for its outbound Internet access.',
	proxyport: 'Port where the proxy server is listening.',
	proxyuser: 'Username for authentication to the proxy server. Optional, leave blank to not use authentication.',
	proxypass: 'Password for authentication to the proxy server. It is stored with the configuration and never shown again.',
	lb_use_sticky: 'Successive connections are redirected via gateways in a round-robin manner, with connections from the same source ' +
		'sent via the same gateway. This "sticky connection" exists as long as there are states that refer to it. Once the states ' +
		'expire, so does the sticky connection, and further connections from that host go via the next gateway in the round robin.',
	srctrack: 'Source tracking timeout for sticky connections in seconds. By default this is 0, so source tracking is removed as ' +
		'soon as the state expires. A higher timeout makes the source/destination relationship persist for longer.',
	schedule_states: 'By default, when a schedule expires, connections permitted by that schedule are killed. This option keeps ' +
		'existing connections instead of clearing their states.',
	remove_failover_states_default: 'Controls the state killing behavior for the system\'s default gateway when it is set to a ' +
		'failover gateway group.',
	keep_failover_states: 'Controls the default state killing behavior for all failover gateway groups on gateway recovery. ' +
		'It only affects states created by firewall rules with policy routing.',
	gw_down_kill_states: 'Controls the state killing behavior when the gateway monitor finds a gateway down (once per failure). Killing states for ' +
		'specific down gateways only affects states created by policy routing rules and reply-to. Behaviors except "Flush all" ' +
		'can be overridden per gateway. Not triggered by gateways with monitoring disabled, monitoring action disabled, or ' +
		'forced down. It may have no effect on dynamic gateways during a link loss.',
	skip_rules_gw_down: 'By default, when a rule names a gateway and that gateway is down, the rule is created without the ' +
		'gateway. This option omits the entire rule instead.',
	dpinger_dont_add_static_routes: 'By default the firewall adds static routes for gateway monitor IP addresses so that traffic ' +
		'to the monitor address leaves via the correct interface. This option turns that off.',
	use_mfs_tmpvar: 'Use /tmp and /var as RAM disks (in-memory file systems) rather than the disk. Setting this erases the current ' +
		'data in /tmp and /var. RRD data, DHCP leases and the log directory are kept through the periodic backups below. ' +
		'Changing this setting needs a reboot.',
	use_mfs_tmp_size: 'Size in MiB of the /tmp RAM disk. Do not set lower than 40. Blank uses the default of 40.',
	use_mfs_var_size: 'Size in MiB of the /var RAM disk. Do not set lower than 60. Blank uses the default of 60. Make each RAM ' +
		'disk large enough for the current contents of its directory.',
	rrdbackup: 'Hours between backups of the RRD data, 1 to 24. Leave out to turn the backup off.',
	dhcpbackup: 'Hours between backups of the DHCP leases, 1 to 24. Leave out to turn the backup off.',
	logsbackup: 'Hours between backups of the log directory, 1 to 24. Leave out to turn the backup off. The more frequent the ' +
		'backup, the more writes reach the media.',
};

const heldLabels = {
	harddiskstandby: 'the hard disk standby time', captiveportalbackup: 'the captive portal backup interval',
	php_memory_limit: 'the PHP memory limit', pkg_nochecksig: 'the package signature switch',
};

const mebibytes = bytes => Math.floor(bytes / 1048576) + ' MiB';
const field = (form, name) => form.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');

function annotate(form, state) {
	let serial = 0;
	for (const [name, text] of Object.entries(help)) {
		const control = field(form, name);
		if (!control) continue;
		const note = hint(text);
		note.id = 'misc-help-' + (++serial);
		note.dataset.helpFor = name;
		control.setAttribute('aria-describedby', [control.getAttribute('aria-describedby'), note.id].filter(Boolean).join(' '));
		(control.closest('[data-field]') ?? control).after(note);
		let last = note;
		const extra = [];
		if (name === 'proxypass') extra.push(state.proxypassSet ? 'A proxy password is saved.' : 'No proxy password is saved.');
		if (name === 'use_mfs_tmpvar' && state.memory) {
			extra.push('Free memory: ' + mebibytes(state.memory.ram) + '; with swap: ' + mebibytes(state.memory.withSwap) +
				'. The two RAM disks together cannot exceed the free memory and swap space.');
		}
		if (state.deferred?.[name]) extra.push(state.deferred[name]);
		for (const text of extra) {
			const added = noteLine(text, state.deferred?.[name] === text ? 'warn' : 'info');
			added.dataset.helpFor = name;
			last.after(added);
			last = added;
		}
	}
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request('/api/v1/system/advanced/miscellaneous', {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const kept = Object.entries(state.held ?? {}).filter(([, present]) => present).map(([name]) => heldLabels[name]);
	if (kept.length) {
		target.append(style(el('p', translated('Imported settings kept unchanged and not editable here: ') + kept.join(', ') + '.'), 'notice'));
	}
	const descriptor = registry.operations[operation];
	if (!descriptor) {
		target.append(el('h2', translated('Miscellaneous')), el('p', translated('Your key does not allow changing the miscellaneous settings.')));
		return;
	}
	settingsForm(target, {operation, descriptor, values: state, title: 'Miscellaneous', submit: 'Save', api, signal, sections, accordion: 'system-advanced-misc', collapse: true,
		saved: receipt => ctx.reload(receipt.message)});
	annotate(target.querySelector('form'), state);
}
