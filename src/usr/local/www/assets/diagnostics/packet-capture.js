/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Diagnostics > Packet Capture (pinned diag_packet_capture.php): capture options with the custom untagged and tagged filters,
// Start and Stop, the output with view detail, view type, name lookup, auto-scroll and copy, and Download and Clear captures
// of the last capture. A capture always ends at its duration or size limit.
import {registerForm} from '../shared/commands.js';
import {settingsForm, withHelp} from '../shared/settings-form.js';
import {message} from '../shared/language.js';
import {facts} from '../shared/page-parts.js';
import {badge, banner, button, card, choices, control, el, errorOutput, hint, style, toolbar, toolbarFill, toSwitch} from '../shared/ui.js';

const page = '/api/v1/diagnostics/packet-capture';
const text = (...sentences) => sentences.map(sentence => message(sentence)).join(' ');
const reasons = {stopped: 'Stopped by the operator', count: 'Packet count reached', duration: 'Maximum duration reached',
	size: 'Maximum file size reached', ended: 'Ended', failed: 'Failed'};
const size = bytes => bytes < 1024 ? bytes + ' B' : bytes < 1048576 ? (bytes / 1024).toFixed(1) + ' KiB' : (bytes / 1048576).toFixed(1) + ' MiB';
const moment = seconds => seconds ? new Date(seconds * 1000).toLocaleString(document.documentElement.lang) : '–';
const fields = (section, tagged) => [section + '_section_match', ...(tagged ? ['tagged_taglevel', 'tagged_tag_match', 'tagged_tag'] : []),
	...['ipaddress', 'macaddress', 'ethertype', 'protocol', 'port'].flatMap(type => [section + '_' + type + '_match', section + '_' + type])];

const help = {
	interface: 'Interface to capture packets on.',
	count: 'Packets to capture (default 1000, 0 for no limit).',
	length: 'Bytes per packet (default 0 for no limit).',
	duration: 'The capture stops after this time (default 600).',
	size: 'The capture stops when the file reaches this size.',
	promiscuous: 'Off: only traffic to and from the interface, including broadcast and multicast.',
	tagged_taglevel: 'Number of VLAN tags, for stacked VLANs such as QinQ (1 to 9, default 1).',
};

const sections = () => [
	{title: message('Capture options'), icon: 'logs', fields: ['interface', 'filter', 'count', 'length', 'duration', 'size', 'promiscuous'], disclosure: true, open: true,
		help: text('The capture stops at the packet count, the maximum duration or the maximum file size, whichever comes first.')},
	{title: message('Untagged Filter'), icon: 'packet-filter', fields: fields('untagged', false), disclosure: true,
		help: text('Filter options for packets without any VLAN tags. Separate several values with spaces.',
			'With "include any of", fill in at least two types (for example ethertype and port): packets that match either type are captured, not only those that match both.')},
	{title: message('Tagged Filter'), icon: 'vlan', fields: fields('tagged', true), disclosure: true,
		help: text('Filter options for packets that have a VLAN tag set. Specify a tag level to match stacked VLAN packets (such as QinQ). Separate several values with spaces.')},
];

// Values match the pinned page: a preset hides the custom filters; an excluded section or a preset match disables its inputs.
function wireFilters(form) {
	const named = name => form.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');
	const refresh = () => {
		const custom = named('filter').value === 'custom';
		for (const section of ['untagged', 'tagged']) {
			const names = fields(section, section === 'tagged');
			const excluded = named(section + '_section_match').value === 'none';
			for (const name of names) {
				const input = named(name);
				if (!input) continue;
				input.closest('[data-settings-section]').hidden = !custom;
				if (name.endsWith('_section_match')) continue;
				const match = named(name.endsWith('_match') ? name : name + '_match');
				const preset = !name.endsWith('_match') && match && !['any', 'all', 'none', 'or_all', 'or_any'].includes(match.value);
				input.readOnly = excluded || preset;
				input.closest('[data-field]').hidden = excluded;
			}
		}
	};
	form.addEventListener('change', refresh);
	refresh();
}

function commandForm(label, descriptor, command, api, signal, done, {confirmation = '', kind = 'button.secondary'} = {}) {
	const form = el('form');
	const submit = el('button', label);
	submit.type = 'submit';
	style(submit, kind, 'button.small');
	form.append(submit, errorOutput());
	registerForm(form, {descriptor, signal, computed: {}, confirmation: () => confirmation, async execute(body) {
		const receipt = await api.request(descriptor.path, {method: descriptor.method, command, body, signal});
		if (!signal.aborted) await done(receipt.message);
	}});
	return form;
}

function lastFacts(last) {
	const rows = [[message('File'), last.filename], [message('Size'), size(last.size)], [message('Packets'), String(last.packets)],
		[message('Started'), moment(last.started)]];
	if (last.stopped) rows.push([message('Stopped'), moment(last.stopped)], [message('Result'), message(reasons[last.reason] ?? 'Ended')]);
	return facts(rows);
}

function outputCard(ctx, state, running) {
	const {api, signal} = ctx;
	const panel = card(message('Capture output'), {icon: 'logs'});
	panel.tools.append(badge(message(running ? 'Capturing' : 'Stopped'), running ? 'info' : 'neutral'));
	const named = (field, label) => { field.setAttribute('aria-label', message(label)); field.title = message(label); return field; };
	const detail = named(choices({choices: Object.keys(state.details)}, 'normal', state.details), 'View detail');
	const type = named(choices({choices: Object.keys(state.types)}, 'default', state.types), 'View type');
	const toggle = (label, id, checked) => {
		const box = el('input');
		box.type = 'checkbox'; box.checked = checked; box.id = id;
		const item = el('label');
		item.htmlFor = id;
		style(item, 'checkLabel');
		item.append(control(toSwitch(box)), document.createTextNode(' ' + label));
		return {box, item};
	};
	const {box: lookup, item: lookupItem} = toggle(message('Name lookup'), 'capture-lookup', false);
	const {box: auto, item: autoItem} = toggle(message('Auto-scroll'), 'capture-autoscroll', true);
	const output = el('pre', message('Waiting for output…'));
	output.tabIndex = 0;
	output.setAttribute('aria-label', message('Capture output'));
	output.className = 'fs-console overflow-auto border rounded p-3';
	output.style.maxHeight = '24rem';
	output.style.minHeight = '12rem';
	const note = hint(message('Reverse DNS lookups can make viewing the capture much slower.'));
	const failure = errorOutput();
	failure.setAttribute('role', 'alert');
	let busy = false;
	const load = async () => {
		if (busy) return;
		busy = true;
		try {
			const view = await api.request(page + '/output', {signal, query: new URLSearchParams({viewdetail: detail.value, viewtype: type.value, lookup: lookup.checked ? '1' : '0'})});
			if (signal.aborted) return;
			failure.textContent = '';
			output.textContent = view.output || message(view.running ? 'Waiting for output…' : 'No packets in this capture.');
			note.textContent = view.truncated ? message('The output is shortened. Download the capture to see all of it.')
				: view.running ? message('While capturing, only the newest packets are shown.') : message('Reverse DNS lookups can make viewing the capture much slower.');
			if (view.running && auto.checked) output.scrollTop = output.scrollHeight;
		} catch (error) {
			if (!signal.aborted) failure.textContent = message(error.message);
		} finally {
			busy = false;
		}
	};
	output.addEventListener('scroll', () => { auto.checked = output.scrollHeight <= output.scrollTop + output.clientHeight + 2; });
	const copy = button(message('Copy'), () => navigator.clipboard?.writeText(output.textContent));
	panel.append(toolbar(detail, type, lookupItem, ...(running ? [autoItem] : []), toolbarFill(), button(message('View'), load), copy), output, note, failure);
	return {panel, load};
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request(page, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const ops = registry.operations ?? {};
	const done = result => ctx.reload(message(result));
	if (!state.installed) target.append(banner(message('Packet capture is not available on this system.'), undefined, 'warn'));
	const {running, last} = state;

	if (last) {
		const status = card(message(running ? 'Capture running' : 'Last capture'), {icon: 'logs'});
		status.tools.append(badge(message(running ? 'Capturing' : last.reason === 'failed' ? 'Failed' : 'Stopped'),
			running ? 'info' : last.reason === 'failed' ? 'block' : 'neutral'));
		const summary = el('div');
		summary.append(lastFacts(last));
		status.append(summary);
		if (last.error) status.append(banner(last.error, undefined, 'error'));
		if (running) {
			const command = el('p');
			command.className = 'text-break mb-0';
			command.append(message('Running') + ' ', el('code', last.command));
			status.append(command);
		}
		const bar = toolbar(toolbarFill());
		const failure = errorOutput();
		failure.setAttribute('role', 'alert');
		if (running && ops.stopPacketCapture) bar.append(commandForm(message('Stop'), ops.stopPacketCapture, 'stopPacketCapture', api, signal, done, {kind: 'button.danger'}));
		if (!running && ops.clearPacketCapture) {
			bar.append(commandForm(message('Clear captures'), ops.clearPacketCapture, 'clearPacketCapture', api, signal, done,
				{confirmation: message('Delete the stored packet capture? The capture file and its output are removed.')}));
		}
		if (last.available && ops.startPacketCapture) {
			bar.append(button(message('Download'), async () => {
				failure.textContent = '';
				try {
					await api.download({path: page + '/download', maxBytes: state.maxDownloadBytes}, last.filename, signal);
				} catch (error) {
					if (!signal.aborted) failure.textContent = message(error.message);
				}
			}, ''));
		}
		status.append(bar, failure);
		target.append(status);
	}

	if (running || last?.available) {
		const {panel, load} = ops.startPacketCapture ? outputCard(ctx, state, running) : {panel: null};
		if (panel) target.append(panel);
		if (running) {
			// Poll while capturing; when the worker ends, redraw with the result.
			const timer = setInterval(async () => {
				try {
					const now = await api.request(page, {signal});
					if (signal.aborted) return;
					if (!now.running) { clearInterval(timer); await ctx.reload(); return; }
					const box = target.querySelector('dl');
					box?.replaceWith(lastFacts(now.last));
					await load?.();
				} catch { /* the next tick tries again */ }
			}, 2500);
			signal.addEventListener('abort', () => clearInterval(timer));
			load?.();
		}
	}

	if (running) return;
	if (!ops.startPacketCapture) {
		target.append(hint(message('Your account may view but not start packet captures.')));
		return;
	}
	const values = {...state.defaults, interface: Object.keys(state.interfaces)[0] ?? ''};
	if (last?.interface && Object.hasOwn(state.interfaces, last.interface)) values.interface = last.interface;
	settingsForm(target, {operation: 'startPacketCapture', descriptor: withHelp(ops.startPacketCapture, help), values, title: message('Packet Capture'), submit: message('Start'),
		api, signal, sections: sections(), accordion: 'diagnostics-packet-capture', saved: receipt => done(receipt.message)});
	// The status card has forms of its own (Clear captures); the options form is the last one.
	wireFilters([...target.querySelectorAll('form')].at(-1));
}
