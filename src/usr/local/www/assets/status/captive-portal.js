/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > Captive Portal > Active Users (1.2 status_captiveportal.php): zone picker, the zone tiles, the signed-in users
// with "Show last activity", Disconnect per user and Disconnect all.
import {message as t, serverMessage} from '../shared/language.js';
import {recordList} from '../shared/record-list.js';
import {rowCommand} from '../shared/settings-form.js';
import {banner, button, el, emptyState, statTile, tableWrap} from '../shared/ui.js';
import {registerForm} from '../shared/commands.js';
import {zoneLoad} from '../services/captive-portal-common.js';

const PAGE = '/status/captive-portal';
const when = seconds => seconds ? new Date(seconds * 1000).toLocaleString() : '';
const minutes = value => value ? t('{n} min', {n: value}) : t('None');

function duration(seconds) {
	if (seconds === null) return t('No limit');
	const left = Math.max(0, seconds);
	const hours = Math.floor(left / 3600);
	const rest = Math.floor((left % 3600) / 60);
	return hours ? t('{h} h {m} min', {h: hours, m: rest}) : t('{n} min', {n: rest});
}

function traffic(bytes) {
	if (bytes === null) return t('Unknown');
	if (bytes < 1048576) return (bytes / 1024).toFixed(1) + ' KiB';
	return (bytes / 1048576).toFixed(1) + ' MiB';
}

export async function render(ctx) {
	const loaded = await zoneLoad(ctx, PAGE);
	if (!loaded) return;
	const {data, operations} = loaded;
	const {target: content, api, signal} = ctx;
	if (!data.zone) return;
	if (!data.enabled) content.append(banner(t('The captive portal is not enabled for this zone.'), undefined, 'warn'));
	const methods = {none: t('None (click-through)'), authserver: t('Authentication server'), radmac: t('RADIUS MAC')};
	const tiles = el('div');
	tiles.className = 'fs-kpis mb-7';
	tiles.append(statTile(t('Connected users'), data.rows.length, {tone: data.rows.length ? 'pass' : 'neutral'}));
	if (data.vouchers) {
		tiles.append(statTile(t('Active vouchers'), data.vouchers.active), statTile(t('Used vouchers'), data.vouchers.used),
			statTile(t('Voucher rolls') + ' (' + t('{n} tickets', {n: data.vouchers.tickets}) + ')', data.vouchers.rolls));
	}
	tiles.append(statTile(t('Authentication'), methods[data.method] ?? t('Unknown')), statTile(t('Idle timeout'), minutes(data.idletimeout)),
		statTile(t('Hard timeout'), minutes(data.timeout)));
	content.append(tiles);

	const activity = new URLSearchParams(location.search).get('showact') === '1';
	const multiple = new Set(data.rows.map(row => row.method)).size > 1;
	const toggle = button(activity ? t('Hide last activity') : t('Show last activity'), () => {
		const query = new URLSearchParams(location.search);
		if (activity) query.delete('showact');
		else query.set('showact', '1');
		history.replaceState(history.state, '', location.pathname + '?' + query);
		ctx.reload('');
	});
	const buttons = [toggle];
	const done = receipt => ctx.reload(serverMessage(receipt.message));
	if (operations.disconnectAllCaptivePortal && data.rows.length) {
		const form = el('form');
		const submit = button(t('Disconnect all'), null);
		submit.type = 'submit';
		form.append(submit);
		registerForm(form, {descriptor: operations.disconnectAllCaptivePortal, signal, computed: {zone: () => data.zone},
			confirmation: () => t('Disconnect all users in zone {zone}? Every user must sign in on the portal again.', {zone: data.zone}),
			async execute(body) {
				const receipt = await api.request(operations.disconnectAllCaptivePortal.path,
					{method: 'PUT', command: 'disconnectAllCaptivePortal', body, signal});
				if (!signal.aborted) done(receipt);
			}});
		buttons.push(form);
	}
	const columns = [
		{title: t('Username'), cell: row => row.user},
		{title: t('IP address'), cell: row => el('code', row.ip)},
		...(data.showMac ? [{title: t('MAC address'), cell: row => el('code', row.mac)}] : []),
		...(multiple ? [{title: t('Authentication method'), cell: row => row.method}] : []),
		{title: t('Session start'), cell: row => when(row.start)},
		{title: t('Time left'), cell: row => duration(row.ends === null ? null : row.ends - Date.now() / 1000)},
		...(activity ? [{title: t('Last activity'), cell: row => when(row.activity)}] : [{title: t('Traffic'), cell: row => traffic(row.bytes)}]),
	];
	recordList(content, {
		signal, buttons, rows: data.rows, search: t('Search users'), noun: t('user'), nouns: t('users'),
		empty: t('No users are signed in.'), text: row => [row.user, row.ip, row.mac, row.method].join(' '), columns,
		actions: operations.disconnectCaptivePortalSession ? row => [rowCommand({icon: 'disconnect', label: t('Disconnect {name}', {name: row.user + ' ' + row.ip}),
			command: 'disconnectCaptivePortalSession', descriptor: operations.disconnectCaptivePortalSession, values: {zone: data.zone, session: row.session},
			danger: true, confirmation: t('Disconnect {name}?', {name: row.user + ' ' + row.ip}), api, signal, done})] : undefined,
	});
	if (!data.rows.length && !data.enabled) content.append(emptyState(t('Enable the zone to let users sign in.')));
}

// ---- Dashboard widget "Captive portal" (1.2): the signed-in users of every zone ------------------------------------------------
export async function portalWidgetData(api, signal) {
	const first = await api.request('/api/v1' + PAGE, {signal});
	const zones = [first];
	for (const zone of Object.keys(first.zones).filter(zone => zone !== first.zone)) {
		zones.push(await api.request('/api/v1' + PAGE, {signal, query: new URLSearchParams({zone})}));
	}
	return zones;
}

export function portalWidget(zones, {api, operations, signal}) {
	const rows = zones.flatMap(data => (data.rows ?? []).map(row => ({...row, zone: data.zone})));
	const box = el('div');
	if (!rows.length) {
		box.append(el('p', t('No users are signed in.')));
	} else {
		const grid = el('table');
		const head = grid.createTHead().insertRow();
		for (const title of [t('Username'), t('Zone'), t('IP address'), t('Session start'), t('Actions')]) {
			const cell = el('th', title);
			cell.scope = 'col';
			if (title === t('Actions')) cell.className = 'fs-actions-col';
			head.append(cell);
		}
		const body = grid.createTBody();
		for (const row of rows) {
			const line = body.insertRow();
			for (const value of [row.user, row.zone, row.ip, when(row.start)]) line.insertCell().textContent = value;
			const actions = line.insertCell();
			if (operations.disconnectCaptivePortalSession) {
				actions.append(rowCommand({icon: 'disconnect', label: t('Disconnect {name}', {name: row.user}), command: 'disconnectCaptivePortalSession',
					descriptor: operations.disconnectCaptivePortalSession, values: {zone: row.zone, session: row.session}, danger: true,
					confirmation: t('Disconnect {name}?', {name: row.user}), api, signal, done: () => line.remove()}));
			}
		}
		box.append(tableWrap(grid));
	}
	const link = el('a', t('View captive portal status'));
	link.href = PAGE;
	link.dataset.page = '';
	box.append(link);
	return box;
}
