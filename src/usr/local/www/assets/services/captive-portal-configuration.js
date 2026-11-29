/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > Captive Portal > Configuration (1.2 services_captiveportal.php): the fields of the pinned form in collapsible
// panels, with its conditional fields; the custom pages and images are uploaded in a dialog and can be viewed, downloaded
// or restored to the default.
import {message as t} from '../shared/language.js';
import {certificateField, editorDialog, multiselectField, rowCommand, settingsForm} from '../shared/settings-form.js';
import {banner, button, el, hint, iconButton, labeled, panel, rowActions, showWhen, tableWrap} from '../shared/ui.js';
import {download, loadZone} from './captive-portal-common.js';

const PAGE = '/services/captive-portal/configuration';

const HELP = {
	descr: 'A description may be entered here for administrative reference (not parsed).',
	interface: 'Select the interface(s) to enable for captive portal. Each needs a static IPv4 address.',
	maxprocperip: 'Concurrent connections a client may open to the portal web server. Empty means the default of 10.',
	idletimeout: 'Clients will be disconnected after this amount of inactivity. They may log in again immediately, though. Leave empty for no idle timeout.',
	timeout: 'Clients will be disconnected after this amount of time, regardless of activity. They may log in again immediately, though. Leave empty for no hard timeout (not recommended unless an idle timeout is set).',
	trafficquota: 'Clients will be disconnected after exceeding this amount of traffic, inclusive of both downloads and uploads. They may log in again immediately, though. Leave empty for no traffic quota.',
	noconcurrentlogins: 'Disabled: Do not allow concurrent logins per username or voucher. Multiple: No restrictions to the number of logins per username or voucher. Last login: Only the most recent login is granted; previous logins are disconnected. First login: Further attempts are refused while the first user is active.',
	logoutwin_enable: 'If enabled, a popup window will appear when clients are allowed through the captive portal. This allows clients to explicitly disconnect themselves before the idle or hard timeout occurs.',
	preauthurl: 'Set a default redirection URL. Visitors are redirected to it only if the portal does not know where to send them. Available as $PORTAL_REDIRURL$ in the portal pages.',
	redirurl: 'Set a forced redirection URL. Clients will be redirected to this URL instead of the one they initially tried to access after they have authenticated.',
	blockedmacsurl: 'Blocked MAC addresses will be redirected to this URL when attempting access.',
	preservedb: 'If enabled, connected users will not be disconnected during a reboot.',
	nomacfilter: 'If enabled no attempts will be made to ensure that the MAC address of clients stays the same while they are logged in. This is required when the MAC address of the client cannot be determined (usually because there are routers in between). RADIUS MAC authentication cannot be used then.',
	passthrumacadd: 'When enabled, a MAC pass-through entry is automatically added after the user has successfully authenticated. Users of that MAC address will never have to authenticate again. The logout window is then not shown.',
	freelogins_count: 'The number of times a client can connect without signing in, based on its MAC address. Leave empty to disable.',
	freelogins_resettimeout: 'Used pass-through credits are restored after this waiting period.',
	freelogins_updatetimeouts: 'If enabled, the waiting period restarts when access is attempted after all credits are used.',
	peruserbw: 'If set, the captive portal restricts each user who logs in to the default bandwidth below. RADIUS servers can override the defaults. Leave empty for no limit.',
	auth_method: 'Select how clients prove who they are. None lets them through after accepting the page.',
	auth_server: 'You can add a remote authentication server in the User Manager.',
	auth_server2: 'A second set of servers; clients then see a second user name and password pair.',
	radiusnasid: 'Overrides the default NAS identifier CaptivePortal-<zone>.',
	reauthenticate: 'Connected users are checked again every minute and disconnected when the server refuses them. Their password is cached while they are logged in.',
	localauth_priv: 'Allow only users/groups with the "Captive portal login" privilege set.',
	radmac_secret: 'RADIUS MAC authentication signs devices in with their MAC address as user name and this password. Leave empty to keep the stored secret.',
	radmac_fallback: 'Show the login page when RADIUS MAC authentication fails.',
	radiussession_timeout: 'Disconnect clients after the time given by the RADIUS Session-Timeout attribute.',
	radiustraffic_quota: 'Disconnect clients after the traffic given by ChilliSpot-Max-Total-Octets.',
	radiusperuserbw: 'Limit clients to the WISPr-Bandwidth-Max-Up and -Down values of the RADIUS server.',
	radmac_format: 'The MAC address form sent to RADIUS. Default: 00:11:22:33:44:55, Single dash: 001122-334455, IETF: 00-11-22-33-44-55, Cisco: 0011.2233.4455, Unformatted: 001122334455.',
	radacct_enable: 'Send accounting records for users identified against a RADIUS server.',
	reauthenticateacct: 'No updates, stop and start (also the FreeRADIUS variant) every minute, or interim updates at the interval the server gives.',
	reverseacct: 'Count from the client perspective: Acct-Input-Octets is the download, Acct-Output-Octets the upload.',
	includeidletime: 'Include the idle time in the stop record when a user is disconnected after the idle timeout.',
	httpslogin: 'User name and password are transmitted over HTTPS. A server name and certificate must also be given.',
	httpsname: 'Used in the form action; it should match the certificate. Clients must resolve it to the address of the captive portal interface.',
	certref: 'Certificates with their private key. Create them at System > Certificates.',
	nohttpsforwards: 'Do not redirect connections to port 443 to the portal, which avoids certificate errors. Clients must open an HTTP page to be redirected.',
	customhtml: 'If set, upload a portal page. Otherwise the default login page is used.',
	customlogo: 'Show the uploaded logo on the default login page.',
	custombg: 'Show the uploaded background image on the default login page.',
	termsconditions: 'Text of the terms and conditions on the default login page. HTML tags are removed.',
};

const SECTIONS = [
	{title: 'Zone', icon: 'service', fields: ['enable', 'descr', 'interface', 'maxprocperip']},
	{title: 'Sessions', icon: 'timeouts', fields: ['idletimeout', 'timeout', 'trafficquota', 'noconcurrentlogins', 'logoutwin_enable', 'preservedb']},
	{title: 'Redirects and MAC', icon: 'link', fields: ['preauthurl', 'redirurl', 'blockedmacsurl', 'nomacfilter', 'passthrumacadd', 'freelogins_count',
		'freelogins_resettimeout', 'freelogins_updatetimeouts']},
	{title: 'Bandwidth', icon: 'shaper', fields: ['peruserbw', 'bwdefaultdn', 'bwdefaultup']},
	{title: 'Authentication', icon: 'authentication', fields: ['auth_method', 'auth_server', 'auth_server2', 'radiusnasid', 'reauthenticate',
		'localauth_priv', 'radmac_secret', 'radmac_fallback']},
	{title: 'RADIUS options', icon: 'authentication', fields: ['radiussession_timeout', 'radiustraffic_quota', 'radiusperuserbw', 'radmac_format']},
	{title: 'Accounting', icon: 'monitor', fields: ['radacct_enable', 'radacct_server', 'reauthenticateacct', 'reverseacct', 'includeidletime']},
	{title: 'HTTPS options', icon: 'web-console', fields: ['httpslogin', 'httpsname', 'certref', 'nohttpsforwards']},
	{title: 'Login page', icon: 'theme', fields: ['customhtml', 'customlogo', 'custombg', 'termsconditions']},
];

// "authserver" offers every server, "radmac" only RADIUS ones, as the pinned page does.
function select(choices, value, label, name) {
	const holder = el('div');
	const input = el('select');
	input.dataset.computed = name;
	for (const [key, text] of choices) input.add(new Option(text, key));
	if (value && !choices.some(([key]) => key === value)) input.add(new Option(value, value));
	input.value = value ?? '';
	labeled(holder, label, input);
	return {group: holder.firstElementChild, read: () => input.value};
}

function pagesPanel(ctx, loaded) {
	const {data, operations, done} = loaded;
	const {target: content, api, signal} = ctx;
	const zone = data.zone;
	const box = panel(t('Custom pages and images'), false, {icon: 'theme',
		description: t('Uploaded pages are served as text with their placeholders; code in them is not run.')});
	const grid = el('table');
	const body = grid.createTBody();
	const pages = [['html', t('Portal page contents')], ['err', t('Auth error page contents')], ['logout', t('Logout page contents')]];
	const pageFile = kind => api.request('/api/v1' + PAGE + '/page/' + kind, {signal, query: new URLSearchParams({zone})});
	for (const [kind, label] of pages) {
		const line = body.insertRow();
		line.insertCell().textContent = label;
		line.insertCell().textContent = data.pages[kind] ? t('Custom') : t('Default');
		const actions = rowActions();
		if (data.pages[kind]) {
			actions.append(iconButton('view', t('View {name}', {name: label}), async () => {
				const file = await pageFile(kind);
				const bytes = Uint8Array.from(atob(file.content), character => character.charCodeAt(0));
				editorDialog({host: content, signal}, holder => {
					const heading = el('h2', label);
					const text = el('pre', new TextDecoder().decode(bytes));
					text.tabIndex = 0;
					holder.append(heading, text);
				});
			}), iconButton('download', t('Download {name}', {name: label}), async () => download(await pageFile(kind))));
			if (operations.restoreCaptivePortalPage) {
				actions.append(rowCommand({icon: 'reset', label: t('Restore default page: {name}', {name: label}), command: 'restoreCaptivePortalPage',
					descriptor: operations.restoreCaptivePortalPage, values: {zone, revision: data.revision, kind}, danger: true,
					confirmation: t('Restore the default page and delete the uploaded one?'), api, signal, done}));
			}
		}
		line.insertCell().append(actions);
	}
	for (const [kind, label] of [['logo', t('Logo Image')], ['background', t('Background Image')]]) {
		const line = body.insertRow();
		line.insertCell().textContent = label;
		line.insertCell().textContent = data.images[kind] ?? t('Default');
		line.insertCell();
	}
	box.append(tableWrap(grid));
	if (operations.uploadCaptivePortalPages) {
		const upload = button(t('Upload pages or images'), () => editorDialog({host: content, signal}, holder => {
			const descriptor = operations.uploadCaptivePortalPages;
			const fields = Object.keys(descriptor.fields).filter(name => !['zone', 'revision'].includes(name));
			settingsForm(holder, {operation: 'uploadCaptivePortalPages', descriptor, values: {revision: data.revision}, title: t('Upload pages or images'),
				submit: t('Upload'), api, signal, hidden: {zone: () => zone}, saved: done, alwaysSubmit: fields,
				sections: [{title: t('Files'), icon: 'install', fields,
					help: 'A portal page needs a form that posts to "$PORTAL_ACTION$" with an "accept" button, and "auth_user" and "auth_pass" and/or "auth_voucher" fields when authentication is used. The error page may use "$PORTAL_MESSAGE$"; the logout page "#LOGOUT_URL#", "#SESSION_ID#", "#REDIRURL#", "#ZONE#" and "#MESSAGE#".'}]});
		}));
		box.append(upload);
	}
	return box;
}

export async function render(ctx) {
	const loaded = await loadZone(ctx, PAGE);
	if (!loaded) return;
	const {data, operations, done} = loaded;
	const {target: content, api, signal} = ctx;
	if (data.containsPhp) content.append(banner(t('A stored page contains PHP code, which is not run. Replace it with a page that uses the placeholders.'), undefined, 'warn'));
	const values = data.values;
	const base = operations.saveCaptivePortal;
	if (!base) {
		content.append(banner(t('You may view this zone but not change it.')));
		return;
	}
	const fields = Object.fromEntries(Object.entries(base.fields).map(([name, field]) => [name, HELP[name] ? {...field, help: HELP[name]} : field]));
	const choiceLabels = {
		noconcurrentlogins: {multiple: t('Multiple'), disabled: t('Disabled'), last: t('Last login'), first: t('First login')},
		auth_method: {authserver: t('Use an Authentication backend'), none: t('None, don’t authenticate users'), radmac: t('Use RADIUS MAC Authentication')},
		radmac_format: {default: t('Default'), singledash: t('Single dash'), ietf: 'IETF', cisco: 'Cisco', unformatted: t('Unformatted')},
		reauthenticateacct: {none: t('No updates'), stopstart: t('Stop/Start'), stopstartfreeradius: t('Stop/Start (FreeRADIUS)'), interimupdate: t('Interim')},
	};
	const interfaces = Object.fromEntries(Object.entries(data.interfaces).map(([role, item]) => [role, item.name + ' (' + item.device + ')']));
	const servers = Object.fromEntries(data.servers.map(server => [server, server.replace(' - ', ': ')]));
	const radius = [['', t('None')], ...data.servers.filter(server => server.startsWith('radius - ')).map(server => [server.slice(9), server.slice(9)])];
	settingsForm(content, {operation: 'saveCaptivePortal', descriptor: {...base, fields, choiceLabels}, values: {...values, revision: data.revision},
		title: t('Captive Portal Configuration'), submit: t('Save'), api, signal, saved: done, hidden: {zone: () => data.zone},
		alwaysSubmit: ['radmac_secret'], textareas: ['termsconditions'], accordion: 'captive-portal', collapse: true,
		sections: SECTIONS.map(section => ({...section, title: t(section.title)})),
		fieldEditors: {byName: {
			interface: multiselectField(Object.entries(interfaces)),
			auth_server: multiselectField(Object.entries(servers)),
			auth_server2: multiselectField(Object.entries(servers)),
			radacct_server: (value, spec) => select(radius, value, spec.label, 'radacct_server'),
			certref: certificateField(data.certificates, {none: t('None'), manage: '/system/certificates'}),
		}}});
	const form = content.querySelector('form');
	const checked = name => form.elements.namedItem(name)?.checked === true;
	const chosen = name => [...form.querySelectorAll('[data-computed="' + name + '"] input[type="checkbox"]:checked')].map(box => box.value);
	const method = () => form.elements.namedItem('auth_method')?.value;
	const radiusUsed = () => method() !== 'none' && [...chosen('auth_server'), ...(method() === 'authserver' ? chosen('auth_server2') : [])]
		.some(server => server.startsWith('radius - '));
	const rules = [
		[['bwdefaultdn', 'bwdefaultup'], () => checked('peruserbw')],
		[['freelogins_resettimeout', 'freelogins_updatetimeouts'], () => Number(form.elements.namedItem('freelogins_count')?.value) > 0],
		[['logoutwin_enable'], () => !checked('passthrumacadd')],
		[['auth_server', 'radiusnasid', 'reauthenticate'], () => method() !== 'none'],
		[['auth_server2', 'localauth_priv'], () => method() === 'authserver'],
		[['radmac_secret', 'radmac_fallback'], () => method() === 'radmac'],
		[['radiussession_timeout', 'radiustraffic_quota', 'radiusperuserbw', 'radmac_format', 'radacct_enable'], radiusUsed],
		[['radacct_server', 'reauthenticateacct', 'reverseacct', 'includeidletime'], () => radiusUsed() && checked('radacct_enable')],
		[['httpsname', 'certref', 'nohttpsforwards'], () => checked('httpslogin')],
		[['customlogo', 'custombg', 'termsconditions'], () => !checked('customhtml')],
	];
	for (const [names, predicate] of rules) showWhen(form, names, predicate);
	// A panel whose every row is hidden by a choice above (RADIUS, accounting) is not shown at all.
	const panels = () => {
		for (const section of form.querySelectorAll('[data-settings-section]')) {
			section.hidden = [...section.querySelectorAll('[data-field], [data-repeat]')].every(row => row.closest('[hidden]') !== null && row.closest('[hidden]') !== section);
		}
	};
	form.addEventListener('change', panels);
	form.addEventListener('input', panels);
	panels();
	const notes = hint(t('Enable the DHCP server on the portal interface, with a lease time of at least the hard timeout, and the DNS Resolver or Forwarder so that unknown clients can look up names.'));
	notes.classList.add('mt-5');
	const pages = pagesPanel(ctx, loaded);
	pages.classList.add('mt-7');
	content.append(pages, notes);
}
