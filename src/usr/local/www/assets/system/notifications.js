/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {settingsForm} from '../shared/settings-form.js';
import {message} from '../shared/language.js';
import {button, el, errorOutput, hint, style} from '../shared/ui.js';

const endpoint = '/api/v1/system/advanced/notifications';
const securityLabels = {none: 'None', starttls: 'STARTTLS (upgrade the connection, usually port 587)', ssl: 'SSL/TLS (secure from the start, usually port 465)'};
const defaultPort = {none: 25, starttls: 587, ssl: 465};

function stored(set, what) {
	return set ? ' The saved ' + what + ' is never shown. Tick the Include box to replace it, or save it empty to remove it.' : '';
}

// A test button with its own result line. It sends with the last saved settings, as the pinned page did.
function testButton(fieldset, label, operation, api, signal) {
	const result = el('div');
	result.setAttribute('role', 'status');
	const run = button(message(label), async () => {
		run.disabled = true;
		result.replaceChildren();
		try {
			const outcome = await api.request(endpoint + '/test/' + operation.slice('testNotification'.length).toLowerCase(),
				{method: 'PUT', command: operation, body: {}, signal});
			if (signal.aborted) return;
			if (outcome.ok) result.replaceChildren(style(el('p', message(outcome.message)), 'notice'));
			else { const failure = errorOutput(); failure.textContent = message(outcome.message); result.replaceChildren(failure); }
		} catch (error) {
			if (signal.aborted) return;
			const failure = errorOutput();
			failure.textContent = message(error.message);
			result.replaceChildren(failure);
		} finally {
			run.disabled = false;
		}
	});
	run.dataset.testNotification = operation;
	fieldset.append(
		run,
		hint(
		message('A test notification will be sent even if the service is marked as disabled. The last SAVED values will be used, not necessarily the values entered here.')),
		result);
}

async function notificationsPage(content, api, signal, saved) {
	const [state, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const descriptor = registry.operations.saveNotifications;
	if (!descriptor) {
		content.append(el('h2', message('Notifications')), el('p', message('Your key does not allow changing the notification settings.')));
		return;
	}
	const sections = [
		{title: 'General Settings', fields: ['cert_enable_notify', 'revoked_cert_ignore_notify', 'certexpiredays'],
			help: 'When enabled, the firewall checks CA and certificate expiration times daily and files notices for expired or soon-to-expire entries. The warning period is the lesser of one third of the certificate lifetime minus one day and the Certificate Expiration Threshold, so certificates with a short lifetime are not announced too early. The threshold is the maximum number of days a certificate counts as expiring soon; the default is 27 days.'},
		{title: 'E-Mail', fields: ['disable_smtp', 'smtpipaddress', 'smtpport', 'smtptimeout', 'smtpsecurity', 'sslvalidate', 'smtpfromaddress',
			'smtpnotifyemailaddress', 'smtpusername', 'smtppassword', 'smtpauthmech'],
			help: 'Disabling SMTP keeps the settings below, because some other mechanisms, such as packages, may need them. E-Mail server is the FQDN or IP address of the SMTP server. The port is typically 25, 587 (submission) or 465 (smtps); the timeout is how many seconds to wait for the server, 20 by default. When validation is switched off the certificate is not checked: encryption is used but the identity of the server is not confirmed. Most servers work with the PLAIN authentication mechanism; Exchange or Office365 may need LOGIN. A password is only sent over STARTTLS or SSL/TLS.',
				description: stored(state.smtppasswordSet, 'password').trim() || undefined},
		{title: 'Sounds', fields: ['consolebell', 'disablebeep'],
			help: 'With the console bell on, emergency console messages, such as from a GUI sign-in, ring a bell in connected consoles including serial terminals. On devices with a speaker such messages can beep. Disabling the startup/shutdown beep has no effect on devices without a speaker.'},
		{title: 'Telegram', fields: ['enable_telegram', 'api', 'chatid'],
			help: 'You need a Telegram bot and its API key. The chat ID is the chat ID number (private) or the channel @username (public) that receives the notifications.',
				description: stored(state.apiSet, 'API key').trim() || undefined},
		{title: 'Webhook', fields: ['enable_webhook', 'webhookurl', 'webhook_allow_private'],
			help: 'Posts each notice as JSON to an https address, for example an incoming webhook of a chat service (this replaces Slack). The address is a secret and is never shown. Redirects are not followed, and addresses on private or local networks are refused unless you allow them.'
				+ (state.webhookurlSet ? ' Saved address: ' + (state.webhookhost || 'unreadable') + '.' : ''), description: stored(state.webhookurlSet, 'webhook address').trim() || undefined},
	];
	const shown = {...descriptor, choiceLabels: {...descriptor.choiceLabels, smtpsecurity: securityLabels}};
	const required = Object.entries(descriptor.fields).filter(([, spec]) => spec.required).map(([name]) => name);
	settingsForm(content, {operation: 'saveNotifications', descriptor: shown, values: state, title: 'Notifications', submit: 'Save', api, signal,
		saved: () => saved('Notification settings saved.'), sections, accordion: 'system-advanced-notifications', collapse: true, alwaysSubmit: required});
	const form = content.querySelector('form');
	const fieldsets = new Map([...form.querySelectorAll('[data-settings-section]')].map(section => [section.querySelector('[data-panel-title]')?.textContent, section]));
	// The port follows the connection security while it still holds the default of the previous choice.
	const security = form.querySelector('[name="smtpsecurity"]');
	const port = form.querySelector('[data-computed="smtpport"]');
	if (security && port) {
		let previous = security.value;
		security.addEventListener('change', () => {
			if (Number(port.value) === defaultPort[previous]) port.value = defaultPort[security.value];
			previous = security.value;
		});
	}
	for (const [section, label, operation] of [['E-Mail', 'Test SMTP Settings', 'testNotificationEmail'],
		['Telegram', 'Test Telegram Settings', 'testNotificationTelegram'], ['Webhook', 'Test Webhook Settings', 'testNotificationWebhook']]) {
		if (registry.operations[operation] && fieldsets.has(section)) testButton(fieldsets.get(section), label, operation, api, signal);
	}
}

export async function render(ctx) {
	await notificationsPage(ctx.target, ctx.api, ctx.signal, message => ctx.reload(message));
}
