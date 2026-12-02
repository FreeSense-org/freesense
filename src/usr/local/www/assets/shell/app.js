/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {button, enhance} from '../shared/ui.js';
import {watchSelects} from '../shared/select.js';
import {watch} from '../shared/diagnostic-filters.js';
import {ApplianceClient, RequestError, registerForm, runRegisteredForm} from '../shared/commands.js';
import {endProgress, startProgress} from '../shared/progress.js';
import {configureLive} from '../shared/live.js';
import {passwordSignIn} from './sign-in.js';
import {configureLanguage, message as translated, setLanguage, translateStatic} from '../shared/language.js';
import {ShellNavigation, icon, labelHome} from './navigation.js';
import {NoticeCenter} from './notices.js';
import {notify} from '../shared/notify.js';
import {appearanceAttributes,applyColourMode,rememberAppearance} from './account-appearance.js';
import {facts, node, pageTabs, setTabGroups, table, tabGroupFor, tabGroupLabel} from '../shared/page-parts.js';
import {legacyPage, legacyTitle} from './legacy-pages.js';
import {introduce} from './page-intro.js';

const $ = (selector) => document.querySelector(selector);
const packagePath = /^\/packages\/([a-z][a-z0-9-]{0,47})$/;
const packagePages = new Map();
// The pages of the signed-in session: {id, path, title, module, subPaths, allowed: {read, edit}}. The catalogue is the single
// registration point; showPage resolves the longest matching path here before it consults the legacy adapters.
let cataloguePages = [];
const subPathId = /^[A-Za-z0-9._-]{1,128}$/;
function catalogueMatch(path) {
	let best = null;
	for (const def of cataloguePages) {
		let subPath = null;
		if (path === def.path) subPath = '';
		else if (path.startsWith(def.path + '/')) {
			const rest = path.slice(def.path.length);
			for (const pattern of def.subPaths) {
				if (pattern.endsWith('/{id}')) {
					const prefix = pattern.slice(0, -4);
					if (rest.startsWith(prefix) && subPathId.test(rest.slice(prefix.length))) subPath = rest;
				} else if (rest === pattern) subPath = rest;
			}
		}
		// An editor-only page (no read grant) opens only on its editor sub-paths.
		if (subPath === '' && def.allowed?.read === false) subPath = null;
		if (subPath !== null && (best === null || def.path.length > best.def.path.length)) {
			const pattern = def.subPaths.find(item => item.endsWith('/{id}') && subPath.startsWith(item.slice(0, -4)));
			best = {def, subPath, id: pattern ? subPath.slice(pattern.length - 4) : null};
		}
	}
	return best;
}
// The page behind a location: a catalogue record, or the title of a legacy adapter.
function resolvePage(path, search = '') {
	const found = catalogueMatch(path);
	if (found) return {...found, title: found.def.title};
	const title = legacyTitle(path, search) ?? (packagePath.test(path) || packagePages.has(path) ? 'Packages' : undefined);
	return title ? {title} : null;
}
const view = path => resolvePage(path)?.title;
const content = $('#content');
// The tab strip of the current page sits between the page header and its content, outside the module's own markup.
const tabHost = document.createElement('div');
tabHost.id = 'page-tabs';
$('#page-title').closest('header').after(tabHost);
const keyInput = $('#api-key');
const navigation = new ShellNavigation($('#appliance-menu'), $('#mobile-navigation'), view);
let notices = null;
let accountAvailable = false;
let dashboardStartsLive = true;
let hostnameMenu = '';
let browserTitleOrder = 'system';
let interfaceOrder = 'assigned';
let expandLogFilters = false;
let systemLanguage = 'en_US';
async function applyAppearance(settings) {
	dashboardStartsLive = settings.live !== 'off';
	hostnameMenu = settings.hostname_menu ?? '';
	browserTitleOrder = settings.browser_title ?? 'system';
	interfaceOrder = settings.interface_order ?? 'assigned';
	expandLogFilters = settings.log_filters === 'expanded';
	systemLanguage = settings.systemLanguage ?? systemLanguage;
	const attributes = document.documentElement.dataset;
	for (const [field, attribute] of Object.entries(appearanceAttributes)) {
		if (Object.hasOwn(settings,field)) attributes[attribute] = settings[field];
		else delete attributes[attribute];
	}
	attributes.nav ??= 'top';
	applyColourMode(attributes.mode);
	if (Object.hasOwn(settings,'mode')) rememberAppearance(settings);
	navigation.layout();
	const changed = await setLanguage(settings.language || systemLanguage);
	if (changed) number = new Intl.NumberFormat(document.documentElement.lang,{maximumFractionDigits:1});
	translateStatic(document);
	navigation.language();
	notices?.language();
	navigation.hostname(hostnameMenu,browserTitle);
	labelHome($('nav [data-home]'),permissions?.dashboard ? 'Dashboard' : 'Overview');
	return changed;
}
labelHome($('nav [data-home]'),'Overview');
$('#account-appearance-link').prepend(icon('account'));
let browserTitle = null;
function setPageTitle(page) {
	const pageFirst = browserTitleOrder === 'system' ? browserTitle?.pageFirst : browserTitleOrder === 'page';
	document.title = browserTitle
		? (pageFirst ? [page, browserTitle.host] : [browserTitle.host, page]).join(' - ')
		: page + ' · FreeSense';
}
let permissions = null;
let liveStatisticsAvailable = false;
let activeView = null;
const ruleSelection = {role: ''};

const api = new ApplianceClient(message => { if (permissions) signOut(message); });
// The bundle belongs to a signed-in session; the sign-in screen stays English.
configureLanguage(code => permissions ? api.request('/api/v1/language', {query: new URLSearchParams({lang: code})}) : null);
configureLive({ticket: signal => api.request('/api/v1/status/live-ticket', {method: 'POST', command: 'liveTicket', body: {}, signal}),
	// The live channel's REST fallback reads the {data} envelope; api.request already unwraps it.
	address: socketAddress, read: async (path, signal) => ({data: await api.request(path, {signal})})});
notices = new NoticeCenter({api, button: $('#notices-link'), panel: $('#notice-panel')});

function orderedInterfaces(rows, label) {
	if (interfaceOrder !== 'name') return rows;
	const compare = new Intl.Collator(document.documentElement.lang, {numeric: true, sensitivity: 'base'}).compare;
	return rows.toSorted((left, right) => compare(label(left), label(right)));
}

function signOut(message = '', keepSession = false) {
	if (permissions && !keepSession) rememberAppearance(null);
	$('#sign-in-notice').hidden = true;
	packagePages.clear();
	for (const link of document.querySelectorAll('nav [data-package-service]')) link.remove();
	activeView?.abort();
	activeView = null;
	unloadModule();
	cataloguePages = [];
	setTabGroups({});
	tabHost.replaceChildren();
	ruleSelection.role = '';
	api.authorize('');
	permissions = null;
	content.replaceChildren();
	$('#measurements').replaceChildren();
	$('#workspace').hidden = true;
	$('nav').hidden = true;
	$('#mobile-navigation').hidden = true;
	delete document.documentElement.dataset.signedIn;
	accountAvailable = false;
	systemLanguage = 'en_US';
	void applyAppearance({});
	navigation.reset();
	notices?.stop();
	$('#sign-out').hidden = true;
	$('#sign-in').hidden = false;
	keyInput.value = '';
	fieldError(keyInput, $('#key-error'), message);
	browserTitle = null;
	setPageTitle('Sign in');
	if (!signIn.show(message, keepSession)) keyInput.focus();
}

function fieldError(field, output, message) {
	output.textContent = message;
	if (message) field.setAttribute('aria-invalid', 'true');
	else field.removeAttribute('aria-invalid');
}

const signIn = passwordSignIn({api, credentials: $('#credentials'), keyInput, open: (token, fromPassword) => openSession(token, fromPassword)});
registerForm($('#credentials'), {
	descriptor: {encoding: 'json', fields: {token: {type: 'credential', required: true}}},
	async execute({token}) { return openSession(token, false); }
});
async function openSession(token, fromPassword) {
	{
		$('#sign-in-notice').hidden = true;
		api.authorize(token);
		keyInput.value = '';
		try {
			const session = $('#credentials').hasAttribute('data-local-sign-in')
				? await api.request('/api/v1/session/sign-in', {method: 'POST', command: 'signIn', body: {}})
				: await api.request('/api/v1/session');
			if (session?.authenticated !== true || typeof session.permissions?.interfaces !== 'boolean' ||
				typeof session.permissions?.firewall !== 'boolean') throw new Error('Invalid appliance session.');
			api.authorize(token, typeof session.csrf === 'string' ? session.csrf : '');
			if (fromPassword) signIn.remember(token);
			browserTitle = session.browserTitle ?? null;
			permissions = session.permissions;
			accountAvailable = $('#credentials').hasAttribute('data-local-sign-in');
			let startPage = '/';
			if (accountAvailable) {
				try {
					const settings = await api.request('/api/v1/me/preferences');
					await applyAppearance(settings);
					startPage = settings.start_page;
				}
				catch (error) { if (!permissions) throw error; }
			}
			navigation.account(accountAvailable ? session.account : null, browserTitle?.host?.split('.')[0]);
			navigation.hostname(hostnameMenu, browserTitle);
			packagePages.clear();
			cataloguePages = (session.pages ?? []).filter(item => typeof item?.module === 'string' && Array.isArray(item.subPaths));
			liveStatisticsAvailable = session.liveStatistics !== false;
			$('#sign-in').hidden = true;
			$('#workspace').hidden = false;
			$('nav').hidden = false;
			$('#mobile-navigation').hidden = false;
			document.documentElement.dataset.signedIn = '';
			$('#sign-out').hidden = false;
			// The menu and the tab strips are the server's `navigation` payload (NavigationDefinition): entries, links and grants are decided there.
			setTabGroups(session.navigation?.tabs);
			navigation.render(session.navigation?.menu ?? []);
			labelHome(document.querySelector('nav [data-home]'),permissions.dashboard ? 'Dashboard' : 'Overview');
			for (const item of session.packagePages ?? []) {
				if (!permissions.packages || !packagePath.test('/packages/' + item.id)
					|| !/^\/(?:vpn|services|status|system)\/[a-z][a-z0-9-]{0,47}(?:\/[a-z][a-z0-9-]{0,47})?$/.test(item.path)) continue;
				packagePages.set(item.path, item);
			}
			navigation.sync(accountAvailable);
			notices?.start(permissions);
			const signedInAtRoot = location.pathname === '/' && !location.search && !location.hash;
			if (location.pathname === '/' && !location.search && !location.hash && startPage !== '/'
				&& [...$('nav').querySelectorAll('a[data-page]:not([hidden])')].some(link => link.pathname === startPage)) {
				history.replaceState(null, '', startPage);
			}
			// An unconfigured system opens the Setup Guide after sign-in (1.2 setup wizard), until it is finished or skipped. A changed
			// management address waiting for confirmation opens it from any page.
			const guide = session.setupGuide;
			if (guide && (guide.confirm || (guide.pending && signedInAtRoot))) history.replaceState(null, '', '/system/setup-guide');
			await showPage(true);
		} catch (error) {
			api.authorize('');
			if (fromPassword) signIn.forget();
			keyInput.focus();
			throw error;
		}
	}
}
enhance(document);
watchSelects(document);
watch();
$('#script-needed').hidden = true;
signIn.restore();
keyInput.addEventListener('input', () => fieldError(keyInput, $('#key-error'), ''));
$('#sign-out').addEventListener('click', () => {
	if (accountAvailable) history.replaceState(null, '', '/');
	signIn.logout();
	signOut();
});
$('#refresh').addEventListener('click', () => {
	const filters = content.querySelector('form[data-diagnostic-filters]');
	if (filters) runRegisteredForm(filters);
	else showPage(false, '', '', true);
});
window.addEventListener('popstate', () => showPage(true));
window.addEventListener('pagehide', () => signOut('', true));
document.addEventListener('click', (event) => {
	const link = event.target.closest('a[data-page]');
	if (!link || event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
	const url = new URL(link.href);
	if (url.origin !== location.origin || !view(url.pathname)) return;
	event.preventDefault();
	if (url.pathname + url.search !== location.pathname + location.search) history.pushState(null, '', url.pathname + url.search);
	showPage(true);
});


let activeModule = null;
function unloadModule() {
	const module = activeModule;
	activeModule = null;
	try { module?.unload?.(); } catch { /* a failing unload must not block the next page */ }
}

// Shell internals for the legacy adapters (shell/legacy-pages.js). New pages use the context only.
const shell = {
	table, facts, node, showPage, signOut, applyAppearance, navigation, setPageTitle, orderedInterfaces, liveStatistics, translated, $,
	packagePages, packagePath, ruleSelection,
	get hostnameMenu() { return hostnameMenu; }, get accountAvailable() { return accountAvailable; },
	get dashboardStartsLive() { return dashboardStartsLive; }, get expandLogFilters() { return expandLogFilters; },
	get interfaceOrder() { return interfaceOrder; },
	get browserTitle() { return browserTitle; }, set browserTitle(value) { browserTitle = value; },
	get liveStatisticsAvailable() { return liveStatisticsAvailable; }, set liveStatisticsAvailable(value) { liveStatisticsAvailable = value; },
};

function setCrumb(title) {
	const crumb = $('#page-crumb');
	// The separators are their own elements so a look can draw them as chevrons; the text stays "Section / Page". One wrapper
	// keeps the line together where the crumb is a flex box (side menu).
	const line = document.createElement('span');
	navigation.trail(title).split(' / ').forEach((part, index) => {
		if (index) {
			const separator = document.createElement('span');
			separator.dataset.crumbSeparator = '';
			separator.textContent = ' / ';
			line.append(separator);
		}
		line.append(part);
	});
	crumb.replaceChildren(line);
	crumb.toggleAttribute('data-single',!crumb.textContent.includes(' / '));
}

function setTitle(text) {
	const title = translated(text);
	$('#page-title').textContent = title;
	setCrumb(title);
	setPageTitle(title);
}

async function showPage(focus, notice = '', selected = '', refresh = false, aliasDraft = null) {
	if (!permissions) return;
	activeView?.abort();
	unloadModule();
	activeView = new AbortController();
	const {signal} = activeView;
	startProgress();
	const found = resolvePage(location.pathname, location.search);
	const name = found?.title;
	content.replaceChildren();
	const groupId = found?.def?.tabGroup && !found.subPath ? found.def.tabGroup : tabGroupFor(location.pathname + location.search);
	tabHost.replaceChildren(...(groupId ? [pageTabs(groupId, location.pathname + location.search)] : []).filter(Boolean));
	$('#measurements').replaceChildren();
	$('#live').hidden = true;
	$('#refresh').hidden = false;
	content.lang = name === 'Account' || groupId === 'fleet' || location.pathname === '/system/central-management' ? document.documentElement.lang : 'en';
	$('#page-title').textContent = translated(name ?? 'Page unavailable');
	setPageTitle(translated(name ?? 'Unavailable'));
	navigation.current(location.pathname);
	setCrumb(translated(name ?? 'Page unavailable'));
	if (name) introduce(signal, {path: location.pathname, title: name, packageId: packagePages.get(location.pathname)?.id});
	if (name === 'Account') $('#account-appearance-link').setAttribute('aria-current', 'page');
	else $('#account-appearance-link').removeAttribute('aria-current');
	// A page named like its tab ("Settings", "ACLs") takes the feature's name as its heading; the tab already says which part it is.
	const feature = ['Settings', 'Overview', 'Servers', 'ACLs', 'PPS', 'GPS'].includes(name) && groupId ? tabGroupLabel(groupId) : null;
	if (feature) $('#page-title').textContent = translated(feature);
	if (focus) $('#page-title').focus();
	delete $('#feedback').dataset.kind;
	$('#feedback-retry')?.remove();
	$('#feedback').textContent = translated('Loading…');
	content.dataset.loading = '';
	try {
		if (!found) throw new Error('Unknown appliance page.');
		const ctx = {
			name, target: content, api, signal, permissions, def: found.def ?? null, path: location.pathname + location.search,
			subPath: found.subPath ?? '', id: found.id ?? null, query: new URLSearchParams(location.search),
			navigate(path, message) {
				if (path !== location.pathname) history.pushState(null, '', path);
				return showPage(true, message);
			},
			reload: (message, choice = '') => showPage(false, message, choice),
			setTitle,
			// A page whose unsaved entries a redraw would discard takes the Refresh button away.
			hideRefresh() { if (!signal.aborted) $('#refresh').hidden = true; },
			message(text) { if (!signal.aborted) { $('#feedback').textContent = translated(text); notify(text); } },
			progress: {start: startProgress, end: endProgress},
			setBrowserTitle(info) {
				browserTitle = info;
				navigation.hostname(hostnameMenu, browserTitle);
			},
			shell, selected, aliasDraft, refresh,
		};
		if (found.def) {
			if (found.subPath && !found.def.allowed?.edit) throw new RequestError(403);
			const module = await import(found.def.module);
			if (signal.aborted) return;
			if (typeof module.render !== 'function') throw new Error('Invalid page module.');
			activeModule = module;
			await module.render(ctx);
		} else {
			const adapter = legacyPage(name);
			if (!adapter) throw new RequestError(403);
			await adapter(ctx);
		}
		if (!signal.aborted) {
			$('#feedback').textContent = translated(notice);
			if (notice) notify(notice);
		}
	} catch (error) {
		if (!signal.aborted) {
			// A page that could not be loaded says so as an error, once, with the way to try again beside it.
			$('#feedback').dataset.kind = 'error';
			$('#feedback').textContent = translated(error.message);
			const retry = button(translated('Try again'), () => showPage(false, '', selected, true));
			retry.id = 'feedback-retry';
			$('#feedback').after(retry);
		}
	} finally {
		delete content.dataset.loading;
		endProgress();
	}
}


let number = new Intl.NumberFormat(document.documentElement.lang, {maximumFractionDigits: 1});
function bytes(value) {
	if (!Number.isFinite(value) || value < 0) return translated('Unknown');
	const scale = Math.min(4, Math.floor(Math.log(Math.max(value, 1)) / Math.log(1024)));
	return number.format(value / 1024 ** scale) + ' ' + ['B', 'KiB', 'MiB', 'GiB', 'TiB'][scale];
}

function counter(value) {
	return Number.isSafeInteger(value) && value >= 0 ? value : null;
}

// Compare successive samples from the same connection, assignment and device.
function measurements(packet, previous) {
	if (packet?.type !== 'interfaces' || !Number.isSafeInteger(packet.at) || !Array.isArray(packet.data)) {
		throw new Error('Invalid live statistics.');
	}
	const snapshot = new Map();
	const rows = [];
	for (const item of packet.data) {
		if (!item || typeof item.name !== 'string' || typeof item.device !== 'string' || snapshot.has(item.name)) {
			throw new Error('Invalid live interface.');
		}
		const rx = counter(item.counters?.in_bytes);
		const tx = counter(item.counters?.out_bytes);
		const old = previous.get(item.name);
		const elapsed = old && old.device === item.device ? packet.at - old.at : 0;
		const rate = (current, last) => {
			if (!elapsed || elapsed < 0 || elapsed > 30 || current == null || last == null || current < last) return '—';
			return bytes((current - last) / elapsed) + '/s';
		};
		rows.push([item.description || item.name, bytes(rx), bytes(tx), rate(rx, old?.rx), rate(tx, old?.tx)]);
		snapshot.set(item.name, {at: packet.at, device: item.device, rx, tx});
	}
	const region = $('#measurements');
	region.replaceChildren(rows.length
		? table(['Interface', 'Received', 'Sent', 'Receive rate', 'Send rate'].map(label=>translated(label)), orderedInterfaces(rows, row => row[0]))
		: node('p', translated('No interfaces reported.'), 'quiet'));
	return snapshot;
}

function socketAddress(info) {
	const url = new URL(info.url);
	const permittedHost = url.hostname === location.hostname ||
		(['localhost', '127.0.0.1', '[::1]'].includes(url.hostname) && ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname));
	const permittedEndpoint = location.protocol === 'https:'
		? info.url === 'wss://' + location.host + '/ws/v1/status'
		: permittedHost && ['ws:', 'wss:'].includes(url.protocol);
	if (!permittedEndpoint ||
		url.pathname !== '/ws/v1/status' || info.path !== url.pathname || url.search || url.hash || url.username || url.password ||
		info.protocol !== 'freesense.stats.v1' || typeof info.ticket !== 'string' || !/^[A-Za-z0-9_-]{16,256}$/.test(info.ticket)) {
		throw new Error('Invalid live statistics endpoint.');
	}
	return url.href;
}

function liveStatistics(signal) {
	$('#live').hidden = false;
	const state = $('#stream-state');
	const region = $('#measurements');
	let socket;
	let timer;
	let attempts = 0;
	const clear = (message) => { state.textContent = translated(message); region.replaceChildren(); };
	const retry = () => {
		if (signal.aborted) return;
		clear('Disconnected · retrying');
		timer = setTimeout(connect, Math.min(30000, 1500 * 2 ** Math.min(attempts++, 5)));
	};
	const connect = async () => {
		if (signal.aborted) return;
		clear('Connecting…');
		let previous = new Map();
		try {
			const ticket = await api.request('/api/v1/status/live-ticket', {method: 'POST', command: 'liveTicket', body: {}, signal});
			if (signal.aborted) return;
			socket = new WebSocket(socketAddress(ticket), [ticket.protocol, 'ticket.' + ticket.ticket]);
			socket.onmessage = (event) => {
				if (signal.aborted) return;
				try {
					previous = measurements(JSON.parse(event.data), previous);
					state.textContent = translated('Live');
					attempts = 0;
				} catch {
					socket.close(1000);
				}
			};
			socket.onclose = retry;
		} catch (error) {
			if (signal.aborted) return;
			if (error.status === 503 && location.protocol === 'https:') retry();
			else if (error.status === 403 || error.status === 404 || error.status === 503) clear('Unavailable');
			else retry();
		}
	};
	signal.addEventListener('abort', () => {
		clearTimeout(timer);
		if (socket) { socket.onclose = null; socket.close(); }
	}, {once: true});
	connect();
}
