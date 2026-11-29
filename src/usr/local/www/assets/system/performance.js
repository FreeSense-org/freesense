/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > Advanced > Performance. One descriptor-driven form (settingsForm). The server reports what this hardware can do;
// a setting for hardware that is not there is not offered. Settings that are read at boot say "applies after reboot" and
// the page keeps a notice until the running system was booted with the saved values.
import {settingsForm} from '../shared/settings-form.js';
import {message} from '../shared/language.js';
import {el, hint, style} from '../shared/ui.js';
import {missingPrograms} from '../shared/page-parts.js';

const operation = 'saveAdvancedPerformance';
const reboot = 'Applies after a reboot.';
const reasons = {network: 'packet processing or network buffers', speed_shift: 'Speed Shift / CPPC', microcode: 'CPU microcode',
	pti: 'kernel page table isolation', crypto: 'unloading a cryptographic module', thermal: 'unloading a thermal sensor module'};

const sections = [
	{title: 'Packet Processing', fields: ['netisr_threads']},
	{title: 'Network Buffers', fields: ['nmbclusters']},
	{title: 'Power Savings - Intel Speed Shift / AMD CPPC', fields: ['hwpstate', 'hwpstate_control_level', 'hwpstate_epp']},
	{title: 'Power Savings - PowerD', fields: ['powerd_enable', 'powerd_ac_mode', 'powerd_battery_mode', 'powerd_normal_mode']},
	{title: 'Cryptographic & Thermal Hardware', fields: ['crypto_hardware', 'crypto_qat', 'crypto_ccp', 'crypto_ccr', 'thermal_hardware', 'microcode_early']},
	{title: 'Kernel Page Table Isolation', fields: ['pti_disabled']},
	{title: 'Microarchitectural Data Sampling Mitigation', fields: ['mds_disable']},
];

const field = (form, name) => form.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');

function help(state) {
	const hw = state.hardware;
	return {
		netisr_threads: ['Automatic starts one packet processing thread per CPU and binds it, when the kernel has receive side scaling (RSS). '
			+ (hw.rss ? 'This kernel has RSS.' : 'This kernel does not have RSS, so the choice has no effect.')
			+ (hw.netisrThreads === null ? '' : ' Running threads: ' + hw.netisrThreads + '.'), true],
		nmbclusters: ['Number of network buffer clusters, from 32768 to 16777216. Leave empty for the FreeBSD automatic value'
			+ (hw.nmbclusters === null ? '.' : ' (running: ' + hw.nmbclusters + ').'), true],
		hwpstate: ['Hardware-controlled performance states. Switching them off falls back to the classic frequency control. It takes precedence over PowerD.', true],
		hwpstate_control_level: ['Whether the processor is controlled per core or for the whole package (Intel only).', true],
		hwpstate_epp: ['Energy performance preference from 0 (Performance) to 100 (Energy Efficiency)'
			+ (hw.epp === null ? '.' : '. Running value: ' + hw.epp + '.') + ' Leave empty to keep the processor default. Applied at once.', false],
		powerd_enable: ['PowerD adjusts the CPU frequency to the load. It is applied at once and started at every boot.', false],
		crypto_hardware: ['Automatic loads ossl when it is present, otherwise aesni. A module that is loaded stays loaded until the next reboot.', false],
		crypto_qat: ['Experimental. Offload to the Intel QuickAssist driver. Unloading needs a reboot.', false],
		crypto_ccp: ['Experimental. Offload to the AMD cryptographic coprocessor driver. Unloading needs a reboot.', false],
		crypto_ccr: ['Experimental. Offload to the Chelsio crypto driver. Unloading needs a reboot.', false],
		thermal_hardware: [hw.thermalRecommendation ? 'Automatic loads ' + hw.thermalRecommendation + ' for this processor. Unloading a sensor module needs a reboot.'
			: 'Unloading a sensor module needs a reboot.', false],
		microcode_early: ['Load CPU microcode updates early in boot (recommended). Needs the vendor firmware file and is skipped in virtual machines.', true],
		pti_disabled: ['Warning: forcefully disabling kernel page table isolation removes the Meltdown protection. Only do this on a processor that is not affected. '
			+ 'Current state: ' + (hw.pti === '1' ? 'enabled' : 'disabled') + '.', true],
		mds_disable: ['Warning: a weaker mode leaves the processor open to MDS attacks. Current state: ' + (hw.mds ?? 'unknown') + '. Applied at once.', false],
	};
}

function annotate(form, state) {
	let serial = 0;
	for (const [name, [text, needsReboot]] of Object.entries(help(state))) {
		const control = field(form, name);
		if (!control) continue;
		const anchor = control.closest('[data-field]') ?? control;
		const note = hint(message(text) + (needsReboot ? ' ' + message(reboot) : ''));
		note.id = 'performance-help-' + (++serial);
		note.dataset.helpFor = name;
		control.setAttribute('aria-describedby', [control.getAttribute('aria-describedby'), note.id].filter(Boolean).join(' '));
		anchor.after(note);
	}
}

// Never offer what the hardware cannot do: hide the field, its notes and its error line, and the section when nothing is left.
function restrict(form, state) {
	for (const [name, offered] of Object.entries(state.offered)) {
		const control = field(form, name);
		if (!control) continue;
		if (Array.isArray(offered)) {
			for (const option of [...control.options]) if (!offered.includes(option.value)) option.remove();
			continue;
		}
		if (offered) continue;
		control.closest('[data-field]').hidden = true;
		for (const note of form.querySelectorAll('[data-help-for="' + name + '"], [data-error-for="' + name + '"]')) note.hidden = true;
	}
	for (const section of form.querySelectorAll('[data-settings-section]')) {
		const visible = [...section.querySelectorAll('[data-field]')].some(item => !item.hidden);
		section.hidden = !visible;
	}
}

function nicLink(form) {
	const link = el('a', message('Open NIC Settings'));
	link.href = '/interfaces/nic-settings';
	link.dataset.page = '';
	style(link, 'button.secondary');
	const group = el('div');
	group.append(link, hint(message('Offloads and driver tuning (flow control, interrupt moderation, queues) are set per network adapter on Interfaces > NIC Settings.')));
	const buffers = [...form.querySelectorAll('[data-settings-section]')].find(item => item.querySelector('[data-panel-title]')?.textContent === message('Network Buffers'));
	buffers?.after(group);
}

function notices(content, state) {
	if (state.pendingReboot.length) {
		const what = state.pendingReboot.map(key => message(reasons[key] ?? key)).join(', ');
		const note = style(el('p', message('The running system was not booted with the saved settings for: {what}. They take effect after a reboot.', {what})), 'notice');
		note.dataset.rebootPending = '';
		content.append(note);
	}
}

async function performancePage(content, api, signal, saved) {
	const [state, registry] = await Promise.all([api.request('/api/v1/system/advanced/performance', {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	notices(content, state);
	content.append(...missingPrograms(state.missingPrograms));
	const descriptor = registry.operations[operation];
	if (!descriptor) {
		content.append(el('h2', message('Performance')), el('p', message('Your key does not allow changing the performance settings.')));
		return;
	}
	settingsForm(content, {operation, descriptor, values: state, title: message('Performance'), submit: 'Save', api, signal, sections, accordion: 'system-advanced-performance', collapse: true,
		saved: receipt => saved(receipt)});
	const form = content.querySelector('form');
	annotate(form, state);
	restrict(form, state);
	nicLink(form);
}

export async function render(ctx) {
	await performancePage(ctx.target, ctx.api, ctx.signal, receipt => {
		const what = (receipt.rebootRequired ?? []).map(key => message(reasons[key] ?? key));
		ctx.reload(message(receipt.message) + (what.length ? ' ' + message('Reboot needed for: {what}.', {what: what.join(', ')}) : ''));
	});
}
