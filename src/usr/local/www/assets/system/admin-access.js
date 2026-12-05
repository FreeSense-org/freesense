/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {settingsForm} from '../shared/settings-form.js';
import {message} from '../shared/language.js';
import {banner, el, hint} from '../shared/ui.js';
import {missingPrograms} from '../shared/page-parts.js';

const endpoint = '/api/v1/system/advanced/admin';
const authenticationLabels = {disabled: 'Password or Public Key', enabled: 'Public Key Only', both: 'Require Both Password and Public Key'};
const primaryLabels = {serial: 'Serial Console', video: 'Video Console'};

// The page of the pinned System > Advanced > Admin Access, in its order. Dropped options are listed in planning/system-admin-access.md.
function sections(state) {
	const text = (...sentences) => sentences.map(sentence => message(sentence)).join(' ');
	return [
		{title: 'webConfigurator', fields: ['ssl-certref', 'webguiport', 'webgui-hsts', 'webgui-login-messages', 'noantilockout', 'nodnsrebindcheck', 'althostnames', 'pagenamefirst', 'webgui-api-key-sign-in'],
			help: message(
				'The webConfigurator is served over HTTPS only. It presents the certificate chosen here, or its own self-signed certificate when none is chosen or the chosen one has expired. A change of the certificate or the port restarts the HTTPS server; after a port change open the page on the new port.')
				+ ' ' + text(
					'HSTS tells the browser to use only HTTPS for future requests to the firewall name. Browser-specific steps are needed when the browser already visited the name while HSTS was on.',
					'Lowering the login message level logs successful GUI logins at a non-emergency level; the console bell is set on the Notifications page.',
					'The anti-lockout rule always permits access to the webConfigurator, whatever the user-defined rules say. It can only be disabled while another saved rule permits access, and the Set interface(s) IP address option of the console menu resets it.',
					'DNS rebinding checks block private IP responses from the configured DNS servers; disable them only if they interfere with access or name resolution.',
					'Alternate hostnames are names by which the firewall may be reached without tripping those checks.',
					'The page name first option shows the page before the host name in the browser tab.',
					'API key sign-in also offers signing in with an API key on the sign-in page; REST API access and automation keep working either way.')},
		{title: 'Secure Shell', fields: ['enablesshd', 'sshdkeyonly', 'sshdagentforwarding', 'sshport'],
			help: text(
				'With Public Key Only, SSH access requires authorized keys, configured for each user that has secure shell access. Require Both Password and Public Key needs a valid key and a valid password. The default allows either.',
				'Saving checks the new configuration with sshd first. If the service does not answer afterwards, the previous settings are restored and nothing is saved. Open sessions are not interrupted.')},
		{title: 'Login Protection', fields: ['sshguard_threshold', 'sshguard_blocktime', 'sshguard_detection_time', 'sshguard_whitelist'],
			help: text('Block attackers when their cumulative attack score exceeds the threshold. Most attacks score 10.',
				'Attackers are blocked for the block time in seconds after exceeding it, and each later block lasts 1.5 times longer. Attacks are unblocked at random intervals, so actual block times are longer.',
				'Detection time is how long potential attackers are remembered before their score resets. Addresses on the pass list bypass login protection.')},
		{title: 'Serial Communications', fields: ['enableserial', 'serialspeed', 'primaryconsole'],
			help: text(
				'The serial terminal uses the first serial port at 115200/8/N/1 by default, or the speed chosen here. It redirects console output and messages to the serial port; the console menu stays available from the video console. A null modem serial cable or adapter is required.',
				'The preferred console shows the boot script output. All consoles show the boot messages, console messages and the console menu. Changes take effect after the next restart.')},
		{title: 'Console Options', fields: ['disableconsolemenu'], help: text('Password protect the console menu.')},
	].map((spec, index) => index === 0 ? spec : {...spec, disclosure: true});
}

async function adminAccessPage(content, api, signal, saved) {
	const [state, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const descriptor = registry.operations.saveAdminAccess;
	if (!descriptor) {
		content.append(el('h2', 'webConfigurator'));
		content.append(hint(message('Your key does not allow changing the admin access settings.')));
		return;
	}
	const required = Object.entries(descriptor.fields).filter(([, spec]) => spec.required).map(([name]) => name);
	const certificates = {'': message('Default (self-signed)'), ...state.certificates};
	const shown = {...descriptor, fields: {...descriptor.fields, 'ssl-certref': {type: 'enum', required: false, label: descriptor.fields['ssl-certref'].label, choices: Object.keys(certificates)}},
		choiceLabels: {...descriptor.choiceLabels, sshdkeyonly: authenticationLabels, primaryconsole: primaryLabels, 'ssl-certref': certificates}};
	settingsForm(content, {operation: 'saveAdminAccess', descriptor: shown, values: state, title: 'Admin Access', submit: 'Save', api, signal,
		saved, sections: sections(state), alwaysSubmit: required, accordion: 'system-admin-access'});
	// Login protection is saved but not enforced until sshguard and its firewall table are in place: say so in that panel.
	const guard = state.loginProtection;
	const protection = [...content.querySelectorAll('[data-settings-section]')].find(
		node => ['Login Protection', message('Login Protection')].includes(node.querySelector('[data-panel-title]')?.textContent));
	if (guard && guard.state !== 'enforced' && protection) {
		const notes = guard.missingPrograms?.length ? missingPrograms(guard.missingPrograms) : [banner(message(guard.message), undefined, 'warn')];
		(protection.querySelector('[data-panel-description]') ?? protection.querySelector('[data-panel-header]'))?.after(...notes);
	}
}

export async function render(ctx) {
	await adminAccessPage(ctx.target, ctx.api, ctx.signal, async receipt => {
		if (receipt.browserTitle) ctx.setBrowserTitle(receipt.browserTitle);
		await ctx.reload(message('Admin Access settings saved.'));
	});
}
