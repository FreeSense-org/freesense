/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Dashboard widgets "ZFS" and "Storage" (1.2 widgets/zfs.js and widgets/storage.js). ZFS: per pool its health, capacity meter, used,
// fragmented and error counts, the scrub or resilver line and (from Medium up) the device table, plus the boot environment in use.
// Storage: file system and swap usage; ZFS datasets share their pool's space, so by default only distinct sizes are listed.
import {el, tableWrap} from '../shared/ui.js';
import {message, formatNumber, formatDateTime} from '../shared/language.js';

const number = {format: value => formatNumber(value, {maximumFractionDigits: 1})};
export const bytes = value => {
	const units = ['B','KiB','MiB','GiB','TiB','PiB'];
	let unit = 0;
	while (value >= 1024 && unit < units.length-1) { value /= 1024; unit++; }
	return number.format(value)+' '+units[unit];
};
const level = value => value >= 90 ? 'crit' : value >= 75 ? 'warn' : 'ok';

function meter(title, value) {
	const bar = el('div'), fill = el('span');
	bar.className = 'fs-meter fs-meter-'+level(value);
	bar.setAttribute('role','progressbar'); bar.setAttribute('aria-label',title);
	bar.setAttribute('aria-valuemin','0'); bar.setAttribute('aria-valuemax','100'); bar.setAttribute('aria-valuenow',String(Math.round(value)));
	fill.style.width = Math.min(100,Math.max(0,value))+'%';
	bar.append(fill);
	return bar;
}

function tag(text,tone) {
	const node = el('span',text);
	node.className = 'fs-wtag'+(tone ? ' fs-wtag--'+tone : '');
	return node;
}

const deviceErrors = device => (device.read_errors || 0)+(device.write_errors || 0)+(device.checksum_errors || 0);

function scanText(pool) {
	const scrub = pool.scrub ?? {};
	const kind = scrub.kind === 'resilver' ? message('Resilver') : message('Scrub');
	if (scrub.state === 'running') return message('{kind} running', {kind})+(Number.isFinite(scrub.percent) ? ' · '+number.format(scrub.percent)+'%' : '');
	if (scrub.state === 'finished') return message('Last {kind}: {date}, {errors} errors', {kind: kind.toLowerCase(),
		date: scrub.endedAt ? formatDateTime(scrub.endedAt) : '—', errors: scrub.errors ?? 0});
	if (scrub.state === 'none') return message('Never scrubbed');
	return pool.scan ?? '';
}

/**
 * @param data GET /api/v1/status/zfs
 * @param size the widget size
 * @param scrubControl (pool) => HTMLElement|null, the scrub-now control when the credential may scrub
 */
export function zfsWidget(data, size, scrubControl) {
	const region = el('div'); region.className = 'fs-zfs-pools';
	if (!data.zfs_active || !(data.pools ?? []).length) {
		const none = el('p',message('This system does not use ZFS.')); none.className = 'fs-wempty';
		region.append(none);
		return region;
	}
	for (const pool of data.pools) {
		const health = String(pool.health ?? '').toUpperCase();
		const tone = health === 'ONLINE' ? 'ok' : ['DEGRADED','OFFLINE','REMOVED'].includes(health) ? 'warn' : 'bad';
		const section = el('section'); section.className = 'fs-zfs'; section.dataset.pool = pool.name; section.dataset.health = health;
		const head = el('div'); head.className = 'fs-res-row';
		const name = el('strong',pool.name);
		head.append(name, tag(health, tone === 'ok' ? '' : tone), el('span',message('{size} free',{size: bytes(pool.free)})));
		section.append(head, meter(pool.name, Number(pool.capacity_percent)));
		const facts = el('small');
		facts.append(number.format(pool.capacity_percent)+'% '+message('used')+' · '+(pool.fragmentation ?? '—')+'% '+message('fragmented')+' · ');
		const errors = el('b',String(pool.device_errors ?? 0)+' '+message('errors'));
		if (pool.device_errors) errors.dataset.tone = 'bad';
		facts.append(errors);
		section.append(facts);
		const scan = el('small',scanText(pool)); scan.className = 'fs-zfs-scan';
		section.append(scan);
		if (health !== 'ONLINE' && pool.status) {
			const advice = el('p',pool.status); advice.className = 'fs-zfs-status'; advice.setAttribute('role','status');
			section.append(advice);
		}
		if (size !== 'sm' && (pool.devices ?? []).length) {
			const table = el('table'); table.className = 'fs-wtable';
			const headRow = el('tr');
			for (const text of ['Device','State','Errors']) headRow.append(el('th',message(text)));
			const thead = el('thead'); thead.append(headRow);
			const body = el('tbody');
			for (const device of pool.devices.filter(item => item.depth > 0)) {
				const row = el('tr'); row.dataset.state = device.state;
				const label = el('td',' '.repeat(2*(device.depth-1))+device.name); label.className = 'fs-mono';
				row.append(label, el('td',device.state), el('td',String(deviceErrors(device))));
				body.append(row);
			}
			table.append(thead, body);
			section.append(tableWrap(table));
		}
		const control = scrubControl?.(pool);
		if (control) section.append(control);
		region.append(section);
	}
	const be = data.boot_environment;
	if (be?.current) {
		const foot = el('small',message('Boot environment')+': '+be.current+(be.pending ? ' ('+message('health check pending')+')' : ''));
		foot.className = 'fs-zfs-be';
		region.append(foot);
	}
	return region;
}

/**
 * @param data GET /api/v1/status/storage
 * @param all list every file system (the widget setting); otherwise one line per distinct ZFS size
 */
export function storageWidget(data, all) {
	const list = el('ul'); list.className = 'fs-wlist fs-meters';
	const item = (label, sub, used, total) => {
		const share = total > 0 ? used/total*100 : 0;
		const entry = el('li'); entry.className = 'fs-sysm';
		const row = el('div'); row.className = 'fs-res-row';
		const name = el('span',label); name.className = 'fs-mono';
		if (sub) name.append(' ', el('small',sub));
		row.append(name, el('strong',number.format(share)+'%'));
		entry.append(row, meter(label, share), el('small',message('{used} of {total}',{used: bytes(used), total: bytes(total)})+' · '+message('{size} free',{size: bytes(total-used)})));
		list.append(entry);
	};
	const seen = new Set();
	for (const disk of data.disks ?? []) {
		// ZFS datasets of one pool report the pool's free space: show the root and anything with its own size.
		const key = disk.type === 'zfs' ? disk.device.split('/')[0]+':'+(disk.total_bytes-disk.used_bytes) : disk.device;
		if (!all && disk.type === 'zfs' && disk.mount !== '/' && disk.used_bytes < disk.total_bytes*0.05) continue;
		if (!all && seen.has(key)) continue;
		seen.add(key);
		item(disk.mount, disk.type, disk.used_bytes, disk.total_bytes);
	}
	if (data.swap?.total_bytes > 0) item(message('Swap'), '', data.swap.used_bytes, data.swap.total_bytes);
	if (!list.childElementCount) { const none = el('p',message('No file systems to show.')); none.className = 'fs-wempty'; return none; }
	return list;
}
