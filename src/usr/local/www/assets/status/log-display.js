/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {style, el, errorOutput} from '../shared/ui.js';
import {settingsForm} from '../shared/settings-form.js';
import {registerForm} from '../shared/commands.js';
import {message as translated, formatNumber} from '../shared/language.js';

export async function logDisplayPage(content, api, signal, permissions, saved) {
	const [state,registry,logging] = await Promise.all([api.request('/api/v1/logs/settings',{signal}),api.request('/api/v1/forms',{signal}),
		api.request('/api/v1/logs/settings/firewall',{signal})]);
	if (signal.aborted) return;
	const descriptor = registry.operations.saveLogDisplay;
	if (descriptor) {
		settingsForm(content,{operation:'saveLogDisplay',descriptor,values:state,title:'Log display',submit:'Save',api,signal,saved:() => saved('Log display settings saved.'),sections:[
			{
				title:'Entries',fields:['nentries'],
				help:'Sets the number of recent entries shown. Each firewall log request can display up to 500 entries. Log retention is configured separately.'},
			{title:'Order',fields:['reverse']},
			{
				title:'Raw logs',fields:['rawfilter'],
				help:'The firewall log can show the original collector record. Live view always shows formatted entries. Per-log settings can override the global format.'},
			{title:'Matching rules',fields:['filterdescriptions'],help:'Shows the current saved description for a matching tracker when your account can read that rule.'},
		]});
	} else {
		content.append(el('h2',translated('Log display')));
		const list = el('dl');
		for (const [label,value] of [['GUI log entries',state.nentries],['Order',state.reverse ? 'Newest first' : 'Oldest first'],
			['Raw logs',state.rawfilter ? 'Raw' : 'Formatted'],['Rule descriptions',state.descriptionChoices[state.filterdescriptions]]]) {
			list.append(el('dt',label),el('dd',value));
		}
		content.append(list);
	}

	const loggingForm = registry.operations.saveDefaultRuleLogging;
	const help = 'The default deny covers unmatched IPv4 and IPv6 traffic. Automatic passes cover the configured DHCP client, IPv6 discovery, router advertisements and paired LAN management. Individual rules keep their own logging choice.';
	if (loggingForm) {
		settingsForm(content,{operation:'saveDefaultRuleLogging',descriptor:loggingForm,values:logging,title:'What to log',
			submit:'Save firewall logging',api,signal,saved:() => saved('Firewall logging draft saved. Review and apply the firewall policy to activate it.'),
			sections:[{title:'Firewall',fields:['logdefaultblock','logdefaultpass'],help}]});
	} else {
		content.append(el('h2',translated('What to log')));
		const list = el('dl');
		list.append(el('dt',translated('Default block')),el('dd',logging.logdefaultblock ? 'Logged' : 'Silent'),
			el('dt',translated('Default passes')),el('dd',logging.logdefaultpass ? 'Logged' : 'Silent'));
		content.append(list);
	}
	const policyForm = registry.operations.saveLogPolicy;
	if (policyForm) {
		const policy = await api.request('/api/v1/logs/settings/policy',{signal});
		if (signal.aborted) return;
		settingsForm(content,{operation:'saveLogPolicy',descriptor:policyForm,values:policy,title:'Log policy',
			submit:'Save log policy',api,signal,saved:() => saved('Log policy saved.'),sections:[
				{title:'Messages',fields:['default_log_level','format'],
					help:'Messages below the default level are not written. Per-log settings keep their own display and rotation choices.'},
				{title:'Packets and events',fields:['logbogons','logprivatenets','loglinklocal4','logipoptions','lognginx','logconfigchanges'],
					help:'Firewall rule logging for bogon, private and link-local blocks applies at the next firewall activation. IP option logging applies when the firewall log collector restarts.'},
				{title:'Storage',fields:['disablelocallogging'],help:'This disables local files managed here. Base system logs and services with their own logging rules continue to write.'},
			]});
	}
	const resetForm = registry.operations.resetLogFiles;
	if (resetForm) {
		const form = el('form');
		const submit = el('button',translated('Reset log files'));
		submit.type = 'submit';
		style(submit,'button.danger');
		form.append(submit,errorOutput());
		content.append(el('h2',translated('Reset log files')),el('p',translated('Removes every entry of the system logs and the firewall log, with their rotated files. This cannot be undone.')),form);
		registerForm(form,{descriptor:resetForm,signal,
			confirmation:() => translated('Reset all log files? Every log entry and rotated log file is removed. This cannot be undone.'),
			async execute(body) {
				await api.request(resetForm.path,{method:resetForm.method,command:'resetLogFiles',body,signal});
				if (!signal.aborted) saved('The log files have been reset.');
			}});
	}
	const disclosure = el('details');
	disclosure.append(el('summary',translated('Storage and rotation')));
	content.append(disclosure);
	let loaded = false;
	disclosure.addEventListener('toggle',async () => {
		if (!disclosure.open || loaded) return;
		loaded = true;
		let state;
		try {
			state = await api.request('/api/v1/logs/settings/storage',{signal});
		} catch (error) {
			if (signal.aborted) return;
			const message = el('p',error.message);
			message.setAttribute('role','alert');
			disclosure.append(message);
			return;
		}
		if (signal.aborted) return;
		const descriptor = registry.operations.saveLogStorage;
		const note = 'These settings control /var/log/filter.log. FreeBSD checks the file in whole KiB. Lower retention allows old generations to expire at rotation. Zero retains no new generations.';
		if (descriptor) {
			settingsForm(disclosure,{operation:'saveLogStorage',descriptor,values:state,title:'Firewall decision log',
				submit:'Save storage settings',api,signal,saved:() => saved('Log rotation settings saved.'),
				sections:[{title:'Rotation policy',fields:['logfilesize','logcompressiontype','rotatecount'],help:note + ' Changing compression preserves existing archives.'}]});
		} else {
			disclosure.append(el('h2',translated('Firewall decision log')),el('p',note));
		}
		const effective = state.effective;
		disclosure.append(el('p',translated('Effective firewall log policy: ') + formatNumber(effective.logfilesize)
			+ ' bytes, ' + effective.logcompressiontype + ', ' + effective.rotatecount + ' retained generations.'));
	},{signal});
}
