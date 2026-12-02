/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > NTP: the Settings, ACLs, Serial GPS and PPS tabs of the pinned services_ntpd*.php, in their field order, each one
// descriptor-driven form (settingsForm) with an accordion. Pinned help text moved into the panel `?` popovers. Saving restarts ntpd.
import {serviceToggle, settingsForm} from '../shared/settings-form.js';
import {message} from '../shared/language.js';
import {banner, control, el, hint, labeled, multiselect, style} from '../shared/ui.js';

const endpoint = '/api/v1/services/ntp';
const text = (...sentences) => sentences.map(sentence => message(sentence)).join(' ');

// GPS Type presets (1.2 services_ntpd_gps.php set_gps_default): init commands and the fudge/flag defaults of each receiver type.
const presets = {
	Default: 'JFBVQlgsNDAsR1NWLDAsMCwwLDAqNTkNCiRQVUJYLDQwLEdMTCwwLDAsMCwwKjVDDQokUFVCWCw0MCxaREEsMCwwLDAsMCo0NA0KJFBVQlgsNDAsVlRHLDAsMCwwLDAqNUUNCiRQVUJYLDQwLEdTViwwLDAsMCwwKjU5DQokUFVCWCw0MCxHU0EsMCwwLDAsMCo0RQ0KJFBVQlgsNDAsR0dBLDAsMCwwLDANCiRQVUJYLDQwLFRYVCwwLDAsMCwwDQokUFVCWCw0MCxSTUMsMCwwLDAsMCo0Ng0KJFBVQlgsNDEsMSwwMDA3LDAwMDMsNDgwMCwwDQokUFVCWCw0MCxaREEsMSwxLDEsMQ0K',
	Garmin: 'JFBHUk1DLCwsLCwsLCwsLDMsLDIsOCo1RQ0KJFBHUk1DMSwsMSwsLCwsLFcsLCwsLCwsKjMwDQokUEdSTU8sLDIqNzUNCiRQR1JNTyxHUFJNQywxKjNEDQokUEdSTU8sR1BHR0EsMSoyMA0KJFBHUk1PLEdQR0xMLDEqMjYNCg==',
	Generic: '',
	MediaTek: 'JFBNVEsyMjUsMCoyQg0KJFBNVEszMTQsMSwxLDAsMSwwLDAsMCwwLDAsMCwwLDAsMCwwLDAsMCwwLDEsMCoyOA0KJFBNVEszMDEsMioyRQ0KJFBNVEszMjAsMCoyRg0KJFBNVEszMzAsMCoyRQ0KJFBNVEszODYsMCoyMw0KJFBNVEszOTcsMCoyMw0KJFBNVEsyNTEsNDgwMCoxNA0K',
	SiRF: 'JFBTUkYxMDMsMDAsMDAsMDEsMDEqMjUNCiRQU1JGMTAzLDAxLDAwLDAxLDAxKjI0DQokUFNSRjEwMywwMiwwMCwwMCwwMSoyNA0KJFBTUkYxMDMsMDMsMDAsMDAsMDEqMjQNCiRQU1JGMTAzLDA0LDAwLDAxLDAxKjI0DQokUFNSRjEwMywwNSwwMCwwMCwwMSoyNA0KJFBTUkYxMDAsMSw0ODAwLDgsMSwwKjBFDQo=',
	'U-Blox': 'JFBVQlgsNDAsR0dBLDEsMSwxLDEsMCwwKjVBDQokUFVCWCw0MCxHTEwsMSwxLDEsMSwwLDAqNUMNCiRQVUJYLDQwLEdTQSwwLDAsMCwwLDAsMCo0RQ0KJFBVQlgsNDAsR1NWLDAsMCwwLDAsMCwwKjU5DQokUFVCWCw0MCxSTUMsMSwxLDEsMSwwLDAqNDcNCiRQVUJYLDQwLFZURywwLDAsMCwwLDAsMCo1RQ0KJFBVQlgsNDAsR1JTLDAsMCwwLDAsMCwwKjVEDQokUFVCWCw0MCxHU1QsMCwwLDAsMCwwLDAqNUINCiRQVUJYLDQwLFpEQSwxLDEsMSwxLDAsMCo0NA0KJFBVQlgsNDAsR0JTLDAsMCwwLDAsMCwwKjREDQokUFVCWCw0MCxEVE0sMCwwLDAsMCwwLDAqNDYNCiRQVUJYLDQwLEdQUSwwLDAsMCwwLDAsMCo1RA0KJFBVQlgsNDAsVFhULDAsMCwwLDAsMCwwKjQzDQokUFVCWCw0MCxUSFMsMCwwLDAsMCwwLDAqNTQNCiRQVUJYLDQxLDEsMDAwNywwMDAzLDQ4MDAsMCoxMw0K',
	SureGPS: 'JFBNVEsyMjUsMCoyQg0KJFBNVEszMTQsMSwxLDAsMSwwLDUsMCwwLDAsMCwwLDAsMCwwLDAsMCwwLDEsMCoyRA0KJFBNVEszMDEsMioyRQ0KJFBNVEszOTcsMCoyMw0KJFBNVEsxMDIqMzENCiRQTVRLMzEzLDEqMkUNCiRQTVRLNTEzLDEqMjgNCiRQTVRLMzE5LDAqMjUNCiRQTVRLNTI3LDAuMDAqMDANCiRQTVRLMjUxLDk2MDAqMTcNCg==',
};
const fudge2 = {Default: '', Garmin: '0.600', Generic: '0.400', MediaTek: '0.400', SiRF: '0.704', 'U-Blox': '0.400', SureGPS: '0.407'};

export function nmeaChecksum(command) {
	let sum = 0;
	for (const char of command) sum ^= char.charCodeAt(0);
	return sum.toString(16).toUpperCase().padStart(2, '0');
}

// A multi-line text field for the descriptor field `name` (leap seconds, GPS init commands): a textarea in the shared row grid.
function textEditor(name, label, rows = 6) {
	return value => {
		const area = el('textarea');
		area.rows = rows; area.spellcheck = false; area.value = typeof value === 'string' ? value : '';
		area.dataset.computed = name;
		const group = el('div');
		labeled(group, message(label), area);
		return {group, read: () => area.value};
	};
}

// Interface is the shared multiselect (1.2 used a multi-select): filter, Select all / Clear, count. The stored value stays the list
// of interface names in the offered order; nothing chosen still means "listen on all interfaces".
function interfaceList(label, choices) {
	return value => multiselect(message(label), choices, Array.isArray(value) ? value : [], {name: 'interface'});
}

// A group of checkboxes in one form row under one label (NMEA Sentences).
function checkboxGroup(name, label, choices) {
	return value => {
		const group = el('div');
		group.dataset.field = '';
		style(group, 'field');
		group.dataset.checkboxGroup = name;
		const caption = el('label', message(label));
		style(caption, 'label');
		caption.id = 'ntp-' + name + '-label';
		const list = el('div');
		list.setAttribute('role', 'group');
		list.setAttribute('aria-labelledby', caption.id);
		list.dataset.checkList = '';
		const selected = new Set(Array.isArray(value) ? value.map(String) : []);
		const boxes = [];
		for (const [key, text] of Object.entries(choices)) {
			const box = el('input');
			box.type = 'checkbox'; box.value = key; box.checked = selected.has(key);
			box.id = 'ntp-' + name + '-' + key.replace(/[^a-z0-9]/gi, '-');
			const item = el('label');
			item.htmlFor = box.id;
			style(item, 'checkLabel');
			item.append(control(box), document.createTextNode(' ' + text));
			boxes.push(box);
			list.append(item);
		}
		group.append(caption, list);
		return {group, read: () => boxes.filter(box => box.checked).map(box => box.value)};
	};
}

function settingsTab(state) {
	return [
		{title: 'NTP Server Configuration', fields: ['enable', 'interface', 'servers', 'ntpmaxpeers', 'ntporphan', 'ntpminpoll', 'ntpmaxpoll'], icon: 'time',
			help: text('You may need to disable NTP if FreeSense is running in a virtual machine and the host is responsible for the clock.',
				'Interfaces without an IP address will not be shown. Selecting no interfaces will listen on all interfaces with a wildcard. Selecting all interfaces will explicitly listen on only the interfaces/IPs specified.',
				'NTP will only sync if a majority of the servers agree on the time. For best results configure between 3 and 5 servers, or a pool. If only one server is configured, it will be believed, and if 2 servers are configured and they disagree, neither will be believed.',
				'Prefer: NTP should favor the use of this server more than all others. No Select: NTP should not use this server for time, but stats for this server will be collected and displayed. Type: Server, Peer or a Pool of NTP servers and not a single address. This is assumed for *.pool.ntp.org.',
				'Max candidate pool peers: maximum number of candidate peers in the NTP pool (4 to 25, default 5). Orphan mode allows the system clock to be used when no other clocks are available; the number is the stratum reported during orphan mode (1 to 15, default 12).',
				'Minimum and maximum poll interval for NTP messages; the minimum must be less than or equal to the maximum.')},
		{title: 'Logging', fields: ['statsgraph', 'logpeer', 'logsys', 'clockstats', 'loopstats', 'peerstats'], icon: 'logs', disclosure: true,
			help: text('Peer and system messages are written to the system log. Warning: the statistics options create persistent daily log files in /var/log/ntp.',
				'RRD graphs are not available in this version; the setting is kept.')},
		{title: 'Leap seconds', fields: ['leaptext'], icon: 'time', disclosure: true,
			help: text('Allows NTP to advertise that a leap second addition or subtraction will occur. Normally this is only useful if the server is a stratum 1 time server.',
				'Paste the leap second list from the IETF or IERS (leap-seconds.list) as text.')},
		{title: 'DNS and Authentication', fields: ['dnsresolv', 'serverauth', 'serverauthkeyid', 'serverauthkey', 'serverauthalgo'], icon: 'key', disclosure: true,
			help: text('DNS Resolution forces the IP protocol used to resolve NTP peer names.',
				'Authentication (NTPv3, RFC 1305) allows the NTP client to confirm it is communicating with the intended server, which protects against man-in-the-middle attacks.',
				'Key format: MD5 - 1 to 20 printable characters; SHA1 - a hex-encoded string of 40 characters; SHA256 - a hex-encoded string of 64 characters.',
				state.hasKey ? 'A key is stored; leave the key field empty to keep it.' : '')},
	];
}

const aclTab = [
	{title: 'Default Access Restrictions', fields: ['kod', 'nomodify', 'noquery', 'noserve', 'nopeer', 'notrap'], icon: 'packet-filter',
		help: text('These options control access to NTP from the WAN. Disabling queries also makes Status > NTP unavailable.')},
	{title: 'Custom Access Restrictions', fields: ['rows'], icon: 'network',
		help: text('These options control access to NTP from specific networks. A row with a network and no flags allows everything from that network.')},
];

const gpsTab = [
	{title: 'NTP Serial GPS Configuration', fields: ['gpstype', 'gpsport', 'gpsspeed', 'autobaudinit', 'gpsnmea', 'processpgrmf'], icon: 'serial',
		help: text(
			'A GPS connected via a serial port may be used as a reference clock for NTP. If the GPS also supports PPS and is properly configured and connected, it may also be used as a Pulse Per Second clock reference. A USB GPS may work, but is not recommended due to USB bus timing issues.',
			'For the best results, NTP should have at least three sources of time, so configure at least 2 servers under Services > NTP > Settings.',
			'GPS Type selects a predefined configuration; Default is the configuration of 2.1 and earlier (not recommended). Select Generic if the GPS is not listed. The predefined configurations assume the GPS has already been set to NMEA mode.',
			'A higher baud rate is generally only helpful if the GPS is sending too many sentences; 4800 or 9600 with one sentence is recommended. Autoset and Always Auto start at 4800 in this version.',
			'By default NTP listens for all supported NMEA sentences. Process PGRMF ignores all other NMEA sentences.')},
	{title: 'Clock', fields: ['gpsfudge1', 'gpsfudge2', 'gpsstratum', 'gpsminpoll', 'gpsmaxpoll', 'gpsrefid'], icon: 'timing', disclosure: true,
		help: text(
			'Fudge time 1 is the GPS PPS signal offset (default 0.0); fudge time 2 the GPS time offset (default 0.0). Stratum changes the GPS clock stratum (default 0). Clock ID changes the GPS clock ID (default GPS).')},
	{title: 'Flags', fields: ['gpsprefer', 'gpsnoselect', 'gpsflag1', 'gpsflag2', 'gpsflag3', 'gpsflag4', 'gpssubsec', 'extstatus'], icon: 'settings', disclosure: true,
		help: text(
			'Defaults: prefer, PPS signal processing and kernel PPS discipline on; the rest off. Logging the sub-second fraction rapidly fills the log, but is useful for tuning Fudge time 2. Extended status needs GPGSV or GPGGA enabled by the initialization commands.')},
	{title: 'GPS Initialization', fields: ['gpsinitcmd', 'autocorrect_initcmd'], icon: 'console-menu', disclosure: true,
		help: text(
			'Commands entered here are sent to the GPS during initialization. Read and understand the GPS documentation before changing them. Auto correct calculates and appends the checksum and the "$" and "*" characters; it may not work with some GPS models.')},
];

const ppsTab = [
	{title: 'NTP Serial PPS Configuration', fields: ['ppsport', 'ppsfudge1', 'ppsstratum', 'ppsminpoll', 'ppsmaxpoll', 'ppsflag2', 'ppsflag3', 'ppsflag4'], icon: 'serial',
		help: text(
			'Devices with a Pulse Per Second output such as radios that receive a time signal from DCF77 (DE), JJY (JP), MSF (GB) or WWVB (US) may be used as a PPS reference for NTP. A serial GPS may also be used, but the serial GPS driver would usually be the better option.',
			'A PPS signal only provides a reference to the change of a second, so at least 3 additional time sources should be configured under Services > NTP > Settings.',
			'Fudge time is the PPS signal offset from the actual second (default 0.0). Stratum changes the PPS clock stratum (default 0).')},
	{title: 'Clock ID', fields: ['ppsrefid'], icon: 'timing', help: text('Changes the PPS clock ID (default: PPS).')},
];

const tabs = {
	'services-ntp': ['saveNtpSettings', 'NTP Settings', settingsTab],
	'services-ntp-acls': ['saveNtpAcls', 'NTP ACLs', () => aclTab],
	'services-ntp-gps': ['saveNtpGps', 'NTP Serial GPS', () => gpsTab],
	'services-ntp-pps': ['saveNtpPps', 'NTP PPS', () => ppsTab],
};

// GPS type change: fill the preset like 1.2 (init commands, NMEA all, fudge times, default flags).
function wireGps(form) {
	const field = name => form.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');
	const type = field('gpstype');
	if (!type) return;
	const pgrmf = () => { const row = field('processpgrmf')?.closest('[data-field]'); if (row) row.hidden = !['Garmin', 'Custom'].includes(type.value); };
	type.addEventListener('change', () => {
		pgrmf();
		if (!Object.hasOwn(presets, type.value)) return;
		const set = (name, value) => { const input = field(name); if (input) { if (input.type === 'checkbox') input.checked = value; else input.value = value; } };
		set('gpsinitcmd', presets[type.value] ? atob(presets[type.value]) : '');
		for (const box of form.querySelectorAll('[data-checkbox-group="gpsnmea"] input')) box.checked = box.value === (type.value === 'SureGPS' ? '1' : '0');
		set('processpgrmf', false); set('autobaudinit', false);
		set('gpsfudge1', type.value === 'Default' ? '0.155' : '0'); set('gpsfudge2', fudge2[type.value]);
		if (type.value === 'SureGPS') set('gpsspeed', '16');
		set('gpsstratum', ''); set('gpsrefid', '');
		for (const [name, on] of [['gpsflag1', true], ['gpsflag2', false], ['gpsflag3', true], ['gpsflag4', false], ['gpssubsec', false],
			['extstatus', true], ['autocorrect_initcmd', false]]) set(name, on);
	});
	pgrmf();
	// Prefer and No Select are mutually exclusive (1.2 page script).
	const prefer = field('gpsprefer'), noselect = field('gpsnoselect');
	prefer?.addEventListener('change', () => { if (prefer.checked && noselect) noselect.checked = false; });
	noselect?.addEventListener('change', () => { if (noselect.checked && prefer) prefer.checked = false; });
	// The NMEA checksum calculator of the pinned page, beside the init commands.
	const init = field('gpsinitcmd')?.closest('[data-field]');
	if (init) {
		const input = el('input');
		input.type = 'text'; input.maxLength = 200;
		const output = el('output');
		const holder = el('div');
		labeled(holder, message('NMEA Checksum Calculator'), input);
		const row = holder.firstElementChild ?? holder;
		input.addEventListener('input', () => { output.textContent = input.value ? message('Checksum') + ': ' + nmeaChecksum(input.value) : ''; });
		row.append(output);
		init.after(row, hint(message('Enter the text between "$" and "*" of a NMEA command string.')));
	}
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const id = ctx.def?.id ?? 'services-ntp';
	const [operation, title, sections] = tabs[id] ?? tabs['services-ntp'];
	const [state, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	if (!state.installed) target.append(banner(message('The NTP daemon is not installed on this system. Settings are saved and applied once it is.'), undefined, 'warn'));
	else if (state.enable && !state.running) target.append(banner(message('The NTP service is not running.'), undefined, 'warn'));
	if ((id === 'services-ntp-gps' || id === 'services-ntp-pps') && state.ports.length === 0) {
		target.append(banner(message('This system has no serial ports.'), undefined, 'info'));
	}
	const descriptor = registry.operations?.[operation];
	if (!descriptor) {
		target.append(hint(message('Your account may view but not change these settings.')));
		return;
	}
	const values = {...state, serverauthkey: ''};
	const fieldEditors = {byName: {
		interface: interfaceList('Interface', descriptor.choiceLabels?.interface ?? {}),
		gpsnmea: checkboxGroup('gpsnmea', 'NMEA Sentences', descriptor.choiceLabels?.gpsnmea ?? {}),
		leaptext: textEditor('leaptext', 'Leap seconds', 8),
		gpsinitcmd: textEditor('gpsinitcmd', 'GPS Initialization', 8),
	}};
	const required = Object.entries(descriptor.fields).filter(([, spec]) => spec.required).map(([name]) => name);
	const settings = settingsForm(target, {operation, descriptor, values, title: message(title), submit: message('Save'), api, signal, fieldEditors,
		sections: sections(state), alwaysSubmit: required, accordion: id,
		saved: receipt => ctx.reload(message(receipt?.message ?? 'NTP settings saved.'))});
	if (id === 'services-ntp') serviceToggle(signal, {...settings, name: 'NTP', enabled: state.enable, installed: state.installed, running: state.running});
	if (id === 'services-ntp-gps') wireGps(target.querySelector('form'));
	// The server name needs the room; the three flags are narrow (theme.css --repeat-template).
	const servers = target.querySelector('[data-computed="servers"]');
	servers?.style.setProperty('--repeat-template', 'minmax(11rem, 3fr) minmax(4rem, .8fr) minmax(5.5rem, 1fr) minmax(8rem, 1.2fr) minmax(6.5rem, 1.4fr)');
	const acl = target.querySelector('[data-computed="rows"]');
	acl?.style.setProperty('--repeat-template', 'minmax(9rem, 2.4fr) minmax(3.5rem, .8fr) repeat(6, minmax(3.5rem, 1fr))');
}
