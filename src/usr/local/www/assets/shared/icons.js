/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// One table from FreeSense icon names to Font Awesome 6 Free classes (assets/third-party/fontawesome). Pages and the menu
// ask for an icon by role name and never write a Font Awesome class; to swap a glyph, change this table only.
// An icon is decoration: it is hidden from assistive technology. A control that only shows an icon needs its own accessible name.
import {message} from './language.js';

const ICONS = Object.freeze({
	// Menu groups and pages.
	system: 'fa-solid fa-gear',
	interfaces: 'fa-solid fa-network-wired',
	firewall: 'fa-solid fa-shield-halved',
	services: 'fa-solid fa-server',
	vpn: 'fa-solid fa-lock',
	status: 'fa-solid fa-chart-line',
	diagnostics: 'fa-solid fa-stethoscope',
	help: 'fa-solid fa-circle-question',
	dashboard: 'fa-solid fa-table-cells-large',
	account: 'fa-solid fa-user-shield',
	routing: 'fa-solid fa-route',
	more: 'fa-solid fa-ellipsis',
	gauge: 'fa-solid fa-gauge-high',
	table: 'fa-solid fa-table-list',
	tools: 'fa-solid fa-screwdriver-wrench',
	power: 'fa-solid fa-power-off',
	exchange: 'fa-solid fa-right-left',
	// Actions and states.
	add: 'fa-solid fa-plus',
	edit: 'fa-solid fa-pen',
	delete: 'fa-solid fa-trash',
	save: 'fa-solid fa-floppy-disk',
	view: 'fa-solid fa-eye',
	refresh: 'fa-solid fa-arrows-rotate',
	search: 'fa-solid fa-magnifying-glass',
	filter: 'fa-solid fa-filter',
	download: 'fa-solid fa-download',
	upload: 'fa-solid fa-upload',
	copy: 'fa-regular fa-copy',
	close: 'fa-solid fa-xmark',
	check: 'fa-solid fa-check',
	block: 'fa-solid fa-ban',
	pass: 'fa-solid fa-circle-check',
	warning: 'fa-solid fa-triangle-exclamation',
	info: 'fa-solid fa-circle-info',
	error: 'fa-solid fa-circle-xmark',
	play: 'fa-solid fa-play',
	stop: 'fa-solid fa-stop',
	'chevron-down': 'fa-solid fa-chevron-down',
	'chevron-right': 'fa-solid fa-chevron-right',
	key: 'fa-solid fa-key',
	user: 'fa-solid fa-user',
	'sign-out': 'fa-solid fa-right-from-bracket',
	menu: 'fa-solid fa-bars',
	pause: 'fa-solid fa-pause',
	'arrow-up': 'fa-solid fa-arrow-up',
	'arrow-down': 'fa-solid fa-arrow-down',
	'chevron-up': 'fa-solid fa-chevron-up',
	grip: 'fa-solid fa-grip-vertical',
	traffic: 'fa-solid fa-chart-area',
	leases: 'fa-solid fa-address-book',
	bolt: 'fa-solid fa-bolt',
	package: 'fa-solid fa-puzzle-piece',
	clock: 'fa-regular fa-clock',
	expand: 'fa-solid fa-up-right-and-down-left-from-center',
	'expand-all': 'fa-solid fa-angles-down',
	'collapse-all': 'fa-solid fa-angles-up',
	sliders: 'fa-solid fa-sliders',
	// Page-design concepts (planning/page-design.md section 7).
	'web-console': 'fa-solid fa-desktop',
	'certificate': 'fa-solid fa-certificate',
	'ssh': 'fa-solid fa-terminal',
	'login-protection': 'fa-solid fa-shield-halved',
	'serial': 'fa-solid fa-terminal',
	'console-menu': 'fa-solid fa-list',
	'users': 'fa-solid fa-users',
	'group': 'fa-solid fa-user-group',
	'privileges': 'fa-solid fa-key',
	'password': 'fa-solid fa-lock',
	'authentication': 'fa-solid fa-fingerprint',
	'time': 'fa-solid fa-clock',
	'language': 'fa-solid fa-language',
	'theme': 'fa-solid fa-palette',
	'notifications': 'fa-solid fa-bell',
	'email': 'fa-solid fa-envelope',
	'chat': 'fa-solid fa-paper-plane',
	'updates': 'fa-solid fa-cloud-arrow-down',
	'backup': 'fa-solid fa-floppy-disk',
	'restore': 'fa-solid fa-clock-rotate-left',
	'wan': 'fa-solid fa-globe',
	'lan': 'fa-solid fa-house-signal',
	'wireless': 'fa-solid fa-wifi',
	'vlan': 'fa-solid fa-layer-group',
	'gateway': 'fa-solid fa-route',
	'static-route': 'fa-solid fa-signs-post',
	'dns': 'fa-solid fa-address-book',
	'resolver': 'fa-solid fa-magnifying-glass-location',
	'dhcp': 'fa-solid fa-list-ol',
	'router-advert': 'fa-solid fa-tower-broadcast',
	'rule': 'fa-solid fa-list-check',
	'alias': 'fa-solid fa-tags',
	'nat': 'fa-solid fa-arrows-left-right',
	'port-forward': 'fa-solid fa-right-to-bracket',
	'outbound': 'fa-solid fa-right-from-bracket',
	'virtual-ip': 'fa-solid fa-location-dot',
	'schedule': 'fa-solid fa-calendar-days',
	'shaper': 'fa-solid fa-gauge-high',
	'states': 'fa-solid fa-database',
	'packet-filter': 'fa-solid fa-filter',
	'wireguard': 'fa-solid fa-dragon',
	'tunnel': 'fa-solid fa-tower-cell',
	'logs': 'fa-solid fa-scroll',
	'service': 'fa-solid fa-gears',
	'performance': 'fa-solid fa-gauge',
	'hardware': 'fa-solid fa-microchip',
	'thermal': 'fa-solid fa-temperature-half',
	'boot-environment': 'fa-solid fa-hard-drive',
	'high-availability': 'fa-solid fa-clone',
	'fleet': 'fa-solid fa-sitemap',
	'api': 'fa-solid fa-code',
	'network': 'fa-solid fa-network-wired',
	'monitor': 'fa-solid fa-heart-pulse',
	'timing': 'fa-solid fa-stopwatch',
	'thresholds': 'fa-solid fa-chart-simple',
	'repository': 'fa-solid fa-box-archive',
	'install': 'fa-solid fa-download',
	'revocation': 'fa-solid fa-ban',
	'reflection': 'fa-solid fa-arrows-rotate',
	'tunables': 'fa-solid fa-sliders',
	'ipv6': 'fa-solid fa-6',
	'limits': 'fa-solid fa-gauge-high',
	'timeouts': 'fa-solid fa-hourglass-half',
	'sync': 'fa-solid fa-arrows-rotate',
	'guide': 'fa-solid fa-book-open',
	'explorer': 'fa-solid fa-compass',
	'listeners': 'fa-solid fa-ear-listen',
	'settings': 'fa-solid fa-sliders',
	// PPP (D4): links, the modem, the PPPoE server and the periodic reset.
	'ppp': 'fa-solid fa-phone',
	'link': 'fa-solid fa-link',
	'modem': 'fa-solid fa-sim-card',
	'pppoe-server': 'fa-solid fa-plug',
	'reset': 'fa-solid fa-clock-rotate-left',
	// IPsec (D6): tunnels, phases, mobile clients, proposals, connect/disconnect, security associations and policies.
	'ipsec': 'fa-solid fa-lock',
	'phase1': 'fa-solid fa-handshake',
	'phase2': 'fa-solid fa-diagram-project',
	'mobile': 'fa-solid fa-mobile-screen',
	'proposal': 'fa-solid fa-shuffle',
	'identity': 'fa-solid fa-id-card',
	'connect': 'fa-solid fa-plug',
	'disconnect': 'fa-solid fa-link-slash',
	'sad': 'fa-solid fa-key',
	'spd': 'fa-solid fa-list-check',
	'apply': 'fa-solid fa-circle-check',
	// Guides: one icon per step and per choice.
	'setup-guide': 'fa-solid fa-wand-magic-sparkles',
	'welcome': 'fa-solid fa-hand',
	'identity-name': 'fa-solid fa-tag',
	'router': 'fa-solid fa-network-wired',
	'appliance': 'fa-solid fa-server',
	'static-address': 'fa-solid fa-thumbtack',
	'automatic-address': 'fa-solid fa-bolt',
	'review': 'fa-solid fa-list-check',
	'finish': 'fa-solid fa-flag-checkered',
	'hide': 'fa-solid fa-eye-slash',
	'back': 'fa-solid fa-arrow-left',
	'next': 'fa-solid fa-arrow-right',
});

/** The Font Awesome class list for an icon name, or the generic circle for an unknown name. */
export function iconClass(name) {
	return Object.hasOwn(ICONS, name) ? ICONS[name] : 'fa-regular fa-circle';
}

/** An <i> element showing the icon. Extra class names (for example a size or colour hook) go after the icon classes. */
export function icon(name, ...extra) {
	const node = document.createElement('i');
	node.className = [iconClass(name), ...extra].join(' ');
	node.setAttribute('aria-hidden', 'true');
	return node;
}

// A heading without an explicit icon gets the concept icon its words name (first match wins), else the generic settings icon.
// Keywords are English: page code passes the untranslated title.
const TITLE_ICONS = [
	[/^dashboard$/i, 'dashboard'], [/^wall display$/i, 'monitor'], [/^activity$/i, 'logs'], [/^connections$/i, 'exchange'],
	[/^templates$/i, 'copy'], [/^policies$/i, 'rule'], [/^add and approve$/i, 'review'], [/^deployment factory$/i, 'install'],
	[/web ?configurator|web console|webgui|https/i, 'web-console'], [/revocation|\bcrl\b/i, 'revocation'], [/certificate|\bca\b|authorit/i, 'certificate'],
	[/secure shell|\bssh/i, 'ssh'], [/login protection|sshguard|brute/i, 'login-protection'], [/serial/i, 'serial'], [/console/i, 'console-menu'],
	[/ldap|radius|authentication/i, 'authentication'], [/privilege/i, 'privileges'], [/password/i, 'password'],
	[/\bgroups?\b/i, 'group'], [/\busers?\b|accounts?/i, 'users'], [/api key|\bkeys?\b/i, 'key'], [/rest api|\bapi\b/i, 'api'], [/explorer/i, 'explorer'],
	[/listener/i, 'listeners'], [/guide/i, 'guide'], [/\bntp\b|time ?server|time ?zone|\btime\b/i, 'time'], [/language|locale|locali[sz]ation/i, 'language'],
	[/theme|appearance/i, 'theme'], [/notification/i, 'notifications'], [/e-?mail|smtp/i, 'email'], [/telegram|pushover|slack|chat/i, 'chat'],
	[/update|firmware|branch/i, 'updates'], [/backup/i, 'backup'], [/restore|history/i, 'restore'], [/repositor/i, 'repository'], [/package|catalog/i, 'package'],
	[/install/i, 'install'], [/boot environment/i, 'boot-environment'], [/high availability|pfsync|carp|\bha\b/i, 'high-availability'], [/sync/i, 'sync'],
	[/central management|fleet/i, 'fleet'], [/monitor/i, 'monitor'], [/threshold/i, 'thresholds'], [/timing|interval|probe/i, 'timing'],
	[/gateway/i, 'gateway'], [/static route|routing/i, 'static-route'], [/\bwan\b/i, 'wan'], [/\blan\b/i, 'lan'], [/wireless|wi-?fi/i, 'wireless'],
	[/vlan/i, 'vlan'], [/ipv6|dhcpv6|router advert/i, 'ipv6'], [/resolver|unbound/i, 'resolver'], [/\bdns\b|hostname|domain/i, 'dns'], [/dhcp/i, 'dhcp'],
	[/reflection/i, 'reflection'], [/port forward/i, 'port-forward'], [/outbound/i, 'outbound'], [/\bnat\b|translation/i, 'nat'], [/virtual ip/i, 'virtual-ip'],
	[/schedul/i, 'schedule'], [/shaper|limiter|traffic/i, 'shaper'], [/timeout/i, 'timeouts'], [/state/i, 'states'], [/limit|table size|maximum/i, 'limits'],
	[/scrub|filter|firewall|bogon|alias/i, 'packet-filter'], [/rule/i, 'rule'], [/wireguard/i, 'wireguard'], [/vpn|tunnel|ipsec|openvpn/i, 'tunnel'],
	[/\blogs?\b|logging/i, 'logs'], [/service|daemon/i, 'service'], [/performance|offload|hardware|crypto/i, 'performance'], [/thermal|temperature|power/i, 'thermal'],
	[/tunable|sysctl/i, 'tunables'], [/network|interface|arp|neighbou?r/i, 'network'],
];

/** The concept icon for an (English) heading. */
export function iconForTitle(title) {
	const text = String(title ?? '');
	for (const [pattern, name] of TITLE_ICONS) if (pattern.test(text)) return name;
	return 'settings';
}

export const iconNames = Object.freeze(Object.keys(ICONS));

// ---- The icon of an action (planning/page-design.md section 7, "Actions"): one icon per verb, whatever the page or language. A button, a
// row action or a link-button whose label starts with one of these words gets its icon from this table (shared/ui.js iconifyAction).
const ACTIONS = [
	['save', 'save'], ['apply', 'apply'], ['add', 'add'], ['create', 'add'], ['new', 'add'], ['install', 'install'], ['update', 'updates'],
	['upgrade', 'updates'], ['edit', 'edit'], ['configure', 'edit'], ['change', 'edit'], ['rename', 'edit'], ['delete', 'delete'],
	['remove', 'delete'], ['expire', 'delete'], ['copy', 'copy'], ['duplicate', 'copy'], ['clone', 'copy'], ['enable', 'power'],
	['disable', 'power'], ['activate', 'power'], ['deactivate', 'power'], ['turn on', 'power'], ['turn off', 'power'], ['start', 'play'],
	['stop', 'stop'], ['run', 'play'], ['test', 'play'], ['resume', 'play'], ['send', 'play'], ['ping', 'play'], ['trace', 'play'],
	['capture', 'play'], ['pause', 'pause'], ['restart', 'sync'], ['reboot', 'sync'], ['sync', 'sync'], ['reload', 'refresh'],
	['refresh', 'refresh'], ['retry', 'refresh'], ['try again', 'refresh'], ['renew', 'refresh'], ['reset', 'reset'], ['download', 'download'],
	['export', 'download'], ['upload', 'upload'], ['import', 'upload'], ['restore', 'restore'], ['view', 'view'], ['show', 'view'],
	['details', 'view'], ['open', 'view'], ['review', 'view'], ['inspect', 'view'], ['browse', 'view'], ['approve', 'check'], ['accept', 'check'],
	['allow', 'check'], ['confirm', 'check'], ['done', 'check'], ['finish', 'check'], ['ok', 'check'], ['yes', 'check'], ['select all', 'check'],
	['continue', 'next'], ['next', 'next'], ['back', 'back'], ['previous', 'back'], ['cancel', 'close'], ['close', 'close'], ['dismiss', 'close'],
	['reject', 'close'], ['deny', 'close'], ['decline', 'close'], ['no', 'close'], ['clear', 'close'], ['move up', 'arrow-up'], ['move down', 'arrow-down'],
	['connect', 'connect'], ['disconnect', 'disconnect'], ['search', 'search'], ['filter', 'filter'], ['lookup', 'search'], ['generate', 'bolt'], ['sign in', 'user'],
	['log in', 'user'], ['sign out', 'sign-out'], ['revoke', 'revocation'], ['kill', 'stop'], ['compare', 'exchange'], ['toggle', 'power'],
	['roll back', 'restore'], ['rollback', 'restore'], ['check', 'refresh'], ['wake', 'power'], ['temporarily disable', 'power'], ['enter', 'next'],
	['perform', 'play'], ['full screen', 'expand'], ['traceroute', 'play'], ['learn more', 'help'], ['github', 'link'], ['promote', 'arrow-up'],
];

/** The icon name for an action label in English or the account's language, or null when the label is not an action. */
export function actionIcon(label) {
	const text = String(label ?? '').trim().toLowerCase().replace(/[…:.]+$/, '').replace(/[:,;]+/g, ' ').replace(/\s+/g, ' ');
	if (!text || text.length > 60) return null;
	let found = null;
	for (const [word, name] of ACTIONS) {
		const spoken = [word, translate(word)];
		for (const form of spoken) {
			if (!form) continue;
			// "Delete IGMP entry" starts with its verb; a German label may end with it ("Eintrag löschen").
			if (text === form || text.startsWith(form + ' ') || (form !== word && text.endsWith(' ' + form))) {
				if (found === null || form.length > found.length) found = {length: form.length, name};
			}
		}
	}
	return found?.name ?? null;
}

function translate(word) {
	const text = message(word.charAt(0).toUpperCase() + word.slice(1));
	return text.toLowerCase() === word ? null : text.toLowerCase();
}
