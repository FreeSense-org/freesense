/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {el} from '../shared/ui.js';
import {liveChart} from '../shared/live-chart.js';
import {subscribe} from '../shared/live.js';
import {message as translated, formatNumber, formatDateTime} from '../shared/language.js';

const number = {format: value => formatNumber(value, {maximumFractionDigits: 1})};
const bytes = value => {
	const units = ['B','KiB','MiB','GiB','TiB','PiB'];
	let unit = 0;
	while (value >= 1024 && unit < units.length-1) { value /= 1024; unit++; }
	return number.format(value)+' '+units[unit];
};

// One chart outlives the widget repaints: its element is moved into each new paint, and it lets go of the socket
// subscription once the widget has been off the page for a few seconds.
let cpuLive = null;
function releaseCpu() {
	cpuLive.stop?.();
	cpuLive.chart.destroy();
	cpuLive = null;
}
// A paused dashboard ("widgets load once") keeps the chart without a subscription.
function cpuChart(streaming) {
	if (!cpuLive) {
		const chart = liveChart({label:translated('CPU usage'),series:[
			{key:'user',label:translated('User'),colorVar:'--fs-series-1'},{key:'system',label:translated('System'),colorVar:'--fs-series-2'},
			{key:'interrupt',label:translated('Interrupt'),colorVar:'--fs-series-5'},{key:'other',label:translated('Other'),colorVar:'--fs-series-other'}]});
		cpuLive = {chart,seen:Date.now(),stop:null};
	}
	const state = cpuLive;
	state.seen = Date.now();
	if (streaming && !state.stop) state.stop = subscribe(['system'],({at,data})=>{
		if (!state.chart.element.isConnected) { if (Date.now()-state.seen > 5000 && cpuLive === state) releaseCpu(); return; }
		state.seen = Date.now();
		if (data?.cpu) state.chart.push({at,user:data.cpu.user,system:data.cpu.system,interrupt:data.cpu.interrupt,other:data.cpu.nice});
	});
	else if (!streaming && state.stop) { state.stop(); state.stop = null; }
	return state.chart.element;
}

const level = value => value >= 90 ? 'crit' : value >= 75 ? 'warn' : 'ok';

function meter(parent, title, value, note) {
	if (!Number.isFinite(value)) return;
	const section = el('div'), label = el('div'), bar = el('div'), fill = el('span');
	section.className = 'fs-sysm'; label.className = 'fs-res-row';
	label.append(el('span',title),el('strong',number.format(value)+'%'));
	bar.className = 'fs-meter fs-meter-'+level(value);
	bar.setAttribute('role','progressbar'); bar.setAttribute('aria-label',title);
	bar.setAttribute('aria-valuemin','0'); bar.setAttribute('aria-valuemax','100'); bar.setAttribute('aria-valuenow',String(Math.round(value)));
	fill.style.width = Math.min(100,Math.max(0,value))+'%';
	bar.append(fill);
	section.append(label,bar);
	if (note) section.append(el('small',note));
	parent.append(section);
}

export function systemWidget(info, live, full, streaming = true, update = null) {
	const region=el('div'); region.className='fs-system';
	const hero=el('header'); hero.className='fs-sys-hero';
	if (info?.name) { const name=el('strong',info.name); name.className='fs-sys-name'; hero.append(name); }
	if (info) {
		const versions=el('span'); versions.className='fs-sys-ver';
		for (const [text,strong] of [[info.product,false],[info.version,true],[info.arch,false]]) if (text) {
			const tag=el('span',text); tag.className='fs-wtag'+(strong ? ' fs-wtag--strong' : ''); versions.append(tag); }
		hero.append(versions);
	}
	region.append(hero);
	if (live) {
		const cpu=live.cpu;
		const meters=el('div'); meters.className='fs-sysload';
		region.append(meters);
		meter(meters,translated('CPU'),cpu.usage);
		const graph=el('div'); graph.className='fs-syscpu';
		graph.append(cpuChart(streaming));
		meters.append(graph);
		const summary=[];
		if (cpu.load?.length===3) summary.push(translated('Load {values}',{values:cpu.load.map(n=>number.format(n)).join(' · ')}));
		if (cpu.freq_mhz>0) summary.push(translated('{value} MHz',{value:number.format(cpu.freq_mhz)}));
		if (cpu.usage!==null) summary.push(translated('user {user}%, system {system}%, interrupt {interrupt}%',{user:number.format(cpu.user),system:number.format(cpu.system),interrupt:number.format(cpu.interrupt)}));
		if (summary.length) meters.append(el('small',summary.join(' · ')));
		for (const [label,entry] of [[translated('Memory'),live.memory],[translated('Swap'),live.swap]]) {
			if (entry?.total_bytes>0) meter(meters,label,100*entry.used_bytes/entry.total_bytes,translated('{used} of {total}',{used:bytes(entry.used_bytes),total:bytes(entry.total_bytes)}));
		}
		// The pinned "State table size" and "MBUF Usage" rows: a meter against the limit, or the plain count without one.
		const usage=(title,entry,count,noun)=>{
			if (!entry) return;
			if (entry.limit>0) meter(meters,title,100*count/entry.limit,translated('{used} of {total} '+noun,{used:formatNumber(count),total:formatNumber(entry.limit)}));
			else meters.append(el('small',title+': '+formatNumber(count)));
		};
		usage(translated('State table size'),live.states,live.states?.count,'states');
		usage(translated('MBUF usage'),live.mbufs,live.mbufs?.clusters,'clusters');
	} else region.append(el('p',translated('Live system measurements are unavailable.')));
	if (!info) { region.append(el('p',translated('System information is unavailable.'))); return region; }
	const facts=el('dl'); facts.className='fs-kv';
	const row=(label,value)=>{
		if (value!==null && value!==undefined && value!=='') { const line=el('div'); line.append(el('dt',label),el('dd',value)); facts.append(line); }
	};
	if (Number.isFinite(info.uptime_seconds)) {
		const minutes=Math.floor(info.uptime_seconds/60);
		row(translated('Uptime'),translated('{days}d {hours}h {minutes}m',{days:Math.floor(minutes/1440),hours:Math.floor(minutes%1440/60),minutes:minutes%60}));
	}
	row(translated('Hardware'),info.hardware);
	row(translated('CPU'),[info.cpu,info.cpu_count && translated('{count} CPUs',{count:info.cpu_count})].filter(Boolean).join(' · '));
	row(translated('DNS servers'),info.dns_servers.join(', '));
	if (info.config_changed) row(translated('Config changed'),formatDateTime(info.config_changed));
	if (Number.isFinite(info.temperature)) row(translated('Temperature'),number.format(info.temperature)+' °C');
	const security=info.cpu_security;
	if (security) {
		row(translated('CPU microcode'),security.microcode);
		row(translated('Kernel page-table isolation'),security.pti && translated(security.pti==='enabled' ? 'Enabled' : 'Disabled'));
		row(translated('MDS mitigation'),security.mds);
		row(translated('Hardware crypto'),security.crypto?.length ? security.crypto.join(', ') : null);
	}
	if (update && !update.checkDisabled) {
		const text=update.availableVersion && !update.upToDate && update.availableVersion!==update.installedVersion
			? translated('Version {version} is available',{version:update.availableVersion}) : translated('Up to date');
		const line=el('div'), value=el('dd');
		const link=el('a',text); link.href='/system/update'; link.dataset.page='';
		value.append(link);
		line.append(el('dt',translated('Update')),value);
		facts.append(line);
	}
	if (full) {
		row(translated('Kernel'),info.kernel);
		row(translated('BIOS'),[info.bios.vendor,info.bios.version,info.bios.date].filter(Boolean).join(' · '));
		row(translated('Boot method'),info.boot_method);
		row(translated('Time zone'),info.timezone);
	}
	region.append(facts);
	return region;
}
