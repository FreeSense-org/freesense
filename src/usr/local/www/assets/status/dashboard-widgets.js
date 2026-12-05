/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Dashboard widgets of the 1.2 set that have no page of their own: Firewall log, CARP status, Thermal sensors, Interface
// statistics, S.M.A.R.T. status and Installed packages. Each reader returns the data, each render function builds the body.
import {badge, el} from '../shared/ui.js';
import {facts, table} from '../shared/page-parts.js';
import {formatNumber, message} from '../shared/language.js';
import {bytes} from './storage.js';

function link(text, path) {
	const anchor = el('a', message(text));
	anchor.href = path;
	anchor.dataset.page = '';
	return anchor;
}

const count = value => value === null || value === undefined ? '–' : formatNumber(value);

// ---- Firewall log (1.2 log.widget.php: entries, action filter, interface filter) ----------------------------------------------

export async function logData(api, descriptor, row, signal) {
	const query = new URLSearchParams({limit: row.logEntries ?? '10', presentation: 'display'});
	if (row.logAction && row.logAction !== 'all') query.set('action', row.logAction);
	if (row.logInterface) query.set('interface', row.logInterface);
	return api.request(descriptor.path, {signal, query});
}

export function logWidget(data) {
	const box = el('div');
	if (!data.rows?.length) {
		box.append(el('p', message('No firewall log entries match.')));
	} else {
		box.append(table(['Action', 'Time', 'Interface', 'Source', 'Destination', 'Protocol'].map(label => message(label)), data.rows.map(row => [
			badge(message(row.action === 'pass' ? 'Pass' : 'Block'), row.action === 'pass' ? 'pass' : 'block'), row.time, row.interface,
			row.source, row.destination, String(row.protocol).toUpperCase()])));
	}
	box.append(link('View firewall log', '/status/logs/firewall'));
	return box;
}

// ---- CARP status (1.2 carp_status.widget.php) -------------------------------------------------------------------------------

const CARP = {MASTER: ['Master', 'pass'], BACKUP: ['Backup', 'info'], INIT: ['Init', 'warn'], DISABLED: ['Disabled', 'neutral']};

export function carpWidget(data) {
	const box = el('div');
	if (!data.vips.length) {
		box.append(el('p', message('No CARP virtual IPs are configured.')));
	} else {
		box.append(badge(message(data.enabled ? (data.maintenance ? 'CARP maintenance mode' : 'CARP enabled') : 'CARP disabled'),
			data.enabled && !data.maintenance ? 'pass' : 'warn'),
		table(['Status', 'Interface and VHID', 'Virtual IP'].map(label => message(label)), data.vips.map(vip => {
			const [text, tone] = CARP[vip.status] ?? [vip.status, 'neutral'];
			return [badge(message(text), tone), vip.interface + '@' + vip.vhid, vip.address];
		})));
	}
	box.append(link('Status > CARP', '/status/carp'));
	return box;
}

// ---- Thermal sensors (1.2 thermal_sensors.widget.php: zone, core and PCH sensors, thresholds, Fahrenheit) --------------------

export const toFahrenheit = celsius => celsius * 9 / 5 + 32;

export function thermalWidget(live, row) {
	const box = el('div');
	const sensors = live?.thermal ?? [];
	if (!sensors.length) {
		box.append(el('p', message('No temperature sensors are available on this system.')));
		return box;
	}
	const warn = Number(row.thermalWarn ?? 70), critical = Number(row.thermalCritical ?? 90), fahrenheit = row.thermalUnit === 'fahrenheit';
	const show = value => formatNumber(fahrenheit ? toFahrenheit(value) : value, {maximumFractionDigits: 1}) + (fahrenheit ? ' °F' : ' °C');
	box.append(table(['Sensor', 'Temperature'].map(label => message(label)), sensors.map(sensor => {
		const tone = sensor.celsius >= critical ? 'block' : sensor.celsius >= warn ? 'warn' : 'pass';
		const number = sensor.id.replace(/^[a-z]+/, '');
		const label = sensor.kind === 'core' ? message('CPU core {number}', {number}) : sensor.kind === 'zone' ? message('Thermal zone {number}', {number}) : message('PCH {number}', {number});
		return [label, badge(show(sensor.celsius), tone)];
	})));
	return box;
}

// ---- Interface statistics (1.2 interface_statistics.widget.php: packets, bytes, errors, collisions; orientation) -------------

const STATS = [['Packets in', c => count(c.in_packets)], ['Packets out', c => count(c.out_packets)],
	['Bytes in', c => c.in_bytes === null ? '–' : bytes(c.in_bytes)], ['Bytes out', c => c.out_bytes === null ? '–' : bytes(c.out_bytes)],
	['Errors in', c => count(c.in_errors)], ['Errors out', c => count(c.out_errors)], ['Collisions', c => count(c.collisions)]];

export function interfaceStatsWidget(list, row) {
	const box = el('div');
	const shown = list.filter(item => item.enabled !== false);
	if (!shown.length) {
		box.append(el('p', message('No interfaces to show.')));
		return box;
	}
	const name = item => item.description || item.name.toUpperCase();
	if (row.statsOrientation === 'rows') {
		box.append(table(['Interface', ...STATS.map(([label]) => label)].map(label => message(label)),
			shown.map(item => [name(item), ...STATS.map(([, read]) => read(item.counters))])));
	} else {
		box.append(table(['Statistic', ...shown.map(name)].map(label => message(label)),
			STATS.map(([label, read]) => [message(label), ...shown.map(item => read(item.counters))])));
	}
	box.append(link('Status > Interfaces', '/status/interfaces'));
	return box;
}

// ---- S.M.A.R.T. status (1.2 smart_status.widget.php) -------------------------------------------------------------------------

export async function smartData(api, descriptor, signal) {
	const list = await api.request(descriptor.path, {signal});
	if (!list.installed) return {installed: false, drives: []};
	const drives = await Promise.all(list.drives.slice(0, 16).map(async drive => {
		try {
			const result = await api.request(descriptor.path, {signal, query: new URLSearchParams({device: drive, view: 'info', type: 'x'})});
			const summary = result.result?.summary;
			return {drive, health: summary?.health ?? 'unknown', temperature: summary?.temperature ?? null};
		} catch {
			return {drive, health: 'unknown', temperature: null};
		}
	}));
	return {installed: true, drives};
}

export function smartWidget(data) {
	const box = el('div');
	if (!data.installed) box.append(el('p', message('smartmontools is not installed.')));
	else if (!data.drives.length) box.append(el('p', message('No drives were found.')));
	else {
		box.append(table(['Drive', 'Health', 'Temperature'].map(label => message(label)), data.drives.map(item => [item.drive,
			badge(message({passed: 'Passed', failed: 'Failed'}[item.health] ?? 'Unknown'), {passed: 'pass', failed: 'block'}[item.health] ?? 'neutral'),
			item.temperature === null ? '–' : item.temperature + ' °C'])));
	}
	box.append(link('Diagnostics > S.M.A.R.T. Status', '/diagnostics/smart'));
	return box;
}

// ---- Installed packages (1.2 installed_packages.widget.php) ------------------------------------------------------------------

export function packagesWidget(data) {
	const box = el('div');
	if (!data.available) {
		box.append(el('p', message('The package tools are not available on this system.')));
		return box;
	}
	const rows = data.rows.filter(row => row.kind !== 'system');
	const updates = rows.filter(row => row.canUpgrade).length;
	box.append(facts([[message('Installed packages'), String(rows.length)], [message('Updates available'), String(updates)]]));
	if (rows.length) {
		box.append(table(['Package', 'Version', 'Status'].map(label => message(label)), rows.map(row => [row.name, row.version ?? '–',
			row.canUpgrade ? badge(message('Update available'), 'warn') : badge(message('Up to date'), 'pass')])));
	}
	box.append(link('Installed Packages', '/system/packages'));
	return box;
}
