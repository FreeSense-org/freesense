/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {addButton, emptyState, style, button, el, errorOutput, statTile, modal, drawer, popupMenu, toSwitch} from '../shared/ui.js';
import {message, formatNumber} from '../shared/language.js';
import {registerForm, runRegisteredForm} from '../shared/commands.js';
import {icon as glyph} from '../shared/icons.js';

const sizes = {sm:'Small',md:'Medium',lg:'Large',xl:'Wide',full:'Full width'};
const layoutPath = '/api/v1/dashboard/layout';
const links = [
	['firewall','Rules','/firewall'],['interfaces','Interfaces','/interfaces'],
	['firewallLogs','Logs','/status/logs/firewall'],['configurationHistory','Backup','/diagnostics/configuration-history'],
	['states','States','/diagnostics/states'],['routes','Diagnostics','/diagnostics/routes'],['packages','Packages','/packages'],
];
const quickIcons = {firewall:'firewall',interfaces:'interfaces',firewallLogs:'status',configurationHistory:'save',states:'exchange',routes:'tools',packages:'package'};
const widgetIcons = {system:'gauge',interfaces:'interfaces',traffic:'traffic',gateways:'routing','dhcp-leases':'leases','quick-actions':'bolt',
	zfs:'states',storage:'boot-environment',openvpn:'tunnel',ipsec:'ipsec',ntp:'time',dyndns:'refresh',wol:'power','captive-portal':'users',services:'service'};
const widgetTones = {system:'accent',interfaces:'info',traffic:'info',gateways:'pass','dhcp-leases':'warn','quick-actions':'accent',zfs:'pass',
	storage:'info',openvpn:'pass',ipsec:'pass',ntp:'info',dyndns:'info',wol:'accent','captive-portal':'info',services:'pass'};
const GAP = 18, ROW = 6, HISTORY_SECONDS = 300, HISTORY_POINTS = 400;
const windows = {'1m':60,'2m':120,'5m':300};
const refreshLabel = seconds => seconds === 0 ? message('Off') : seconds === 60 ? message('Every minute')
	: seconds % 60 === 0 ? message('Every {n} minutes',{n:seconds/60}) : message('Every {n} seconds',{n:seconds});
const widgetInterval = (row,meta) => row.refresh ?? meta?.every ?? 30;
const numbers = {format: value => formatNumber(value,{maximumFractionDigits:1})};

function rateText(value) {
	if (!Number.isFinite(value)) return '—';
	const units = ['B/s','KiB/s','MiB/s','GiB/s'];
	let unit = 0;
	while (value >= 1024 && unit < units.length-1) { value /= 1024; unit++; }
	return numbers.format(value)+' '+units[unit];
}

function svgNode(name,attributes={}) {
	const node = document.createElementNS('http://www.w3.org/2000/svg',name);
	for (const [key,value] of Object.entries(attributes)) node.setAttribute(key,value);
	return node;
}

// A link to another page is a button with an icon (the shared look), never underlined text.
function pageLink(name,path) {
	const link = el('a',message(name)); link.href = path; link.dataset.page = ''; link.className = 'btn-outline theme-secondary btn-sm fs-wlink'; link.prepend(glyph('next'),' '); return link;
}

function tag(text,tone='') {
	const node = el('span',text);
	node.className = 'fs-wtag'+(tone ? ' fs-wtag--'+tone : '');
	return node;
}

function line(values,key,series,height) {
	const max = Math.max(1,...values.map(value=>value[key]));
	const points = values.map((value,index)=>(index*100/(values.length-1)).toFixed(1)+','+((height-2)-(height-4)*value[key]/max).toFixed(1));
	const path = svgNode('polyline',{points:points.join(' '),fill:'none','stroke-width':'1.8','vector-effect':'non-scaling-stroke','stroke-linejoin':'round',class:'fs-spark-line'});
	path.dataset.series = series;
	return path;
}

function interfaceRows(entries,ctx) {
	const list = el('div'); list.className = 'fs-nics';
	const states = {up:'Up',admin_down:'Disabled',no_carrier:'No carrier',down:'Down'};
	for (const item of entries) {
		const state = item.link?.state ?? 'unknown', label = message(states[state] ?? 'Unknown');
		const row = el('div'); row.className = 'fs-nic'; row.dataset.link = state;
		const dot = el('span'); dot.className = 'fs-dot';
		dot.dataset.status = state === 'up' ? 'ok' : state === 'admin_down' ? 'off' : 'down';
		const status = el('span',label); status.className = 'visually-hidden';
		const name = el('div'); name.className = 'fs-nic-name';
		const meta = el('div'), tags = meta; meta.className = 'fs-nic-tags';
		meta.append(el('small',item.device));
		const speed = item.link?.speed_mbps;
		if (state === 'up' && speed) {
			tags.append(tag((speed >= 1000 ? numbers.format(speed/1000)+' Gbit/s' : speed+' Mbit/s')+(item.link.duplex ? ' · '+item.link.duplex : '')));
		} else if (state !== 'up') tags.append(tag(label,state === 'admin_down' ? '' : 'bad'));
		name.append(el('strong',item.description || item.name),meta);
		const address = el('div'); address.className = 'fs-nic-addr';
		const v4 = (item.ipv4 ?? []).map(ip=>ip.address), v6 = (item.ipv6 ?? []).map(ip=>ip.address);
		for (const text of v4) address.append(el('div',text));
		if (v6.length) address.append(el('small',v6[0]+(v6.length > 1 ? ' +'+(v6.length-1) : '')));
		// D1: the delegated prefix of a DHCPv6 WAN (the tracking LAN shows its /64 address above).
		if (item.dhcp6?.prefixes?.length) address.append(el('small',message('PD {prefixes}',{prefixes:item.dhcp6.prefixes.join(', ')})));
		if (!v4.length && !v6.length) address.append(el('small','—'));
		const rate = el('div'); rate.className = 'fs-nic-rate';
		const speeds = el('div'); speeds.className = 'fs-nic-bps';
		const down = el('span'), up = el('span');
		down.append(glyph('arrow-down'),rateText(item.rate?.rx)); up.append(glyph('arrow-up'),rateText(item.rate?.tx));
		speeds.append(down,up); rate.append(speeds);
		row.append(dot,status,name,address,rate);
		list.append(row);
	}
	return list;
}

function trafficContent(row,entries,ctx) {
	const order = name => { const index = ['wan','lan'].indexOf(name.toLowerCase()); return index < 0 ? 9 : index; };
	const names = entries.filter(item=>item.counters?.in_bytes != null).map(item=>item.name).sort((a,b)=>order(a)-order(b));
	if (!names.length) return el('p',message('No interface counters are available.'));
	const selected = names.includes(ctx.tabs.get(row.id)) ? ctx.tabs.get(row.id) : names.includes(row.iface) ? row.iface : names[0];
	const region = el('div'); region.className = 'fs-traffic';
	const head = el('div'); head.className = 'fs-traffic-head';
	const tabs = el('div'); tabs.className = 'fs-seg'; tabs.setAttribute('role','group'); tabs.setAttribute('aria-label',message('Interface'));
	for (const name of names) {
		const item = entries.find(entry=>entry.name === name);
		const tab = el('button',item.description || name); tab.type = 'button'; tab.dataset.unstyled = '';
		tab.setAttribute('aria-pressed',String(name === selected));
		tab.addEventListener('click',()=>{ctx.tabs.set(row.id,name);ctx.redraw(row);});
		tabs.append(tab);
	}
	const item = entries.find(entry=>entry.name === selected), since = Date.now()/1000-(windows[row.window] ?? HISTORY_SECONDS);
	const history = (ctx.history.get(selected) ?? []).filter(point=>point.at >= since);
	const now = el('div'); now.className = 'fs-traffic-now';
	for (const [key,label,series] of [['rx','In','1'],['tx','Out','2']]) {
		const legend = el('span'); legend.className = 'fs-legend';
		const swatch = el('i'); swatch.dataset.series = series;
		legend.append(swatch,el('span',message(label)),el('b',rateText(item?.rate?.[key])));
		now.append(legend);
	}
	head.append(tabs,now);
	region.append(head);
	if (history.length < 2) { region.append(el('p',message('Collecting samples…'))); return region; }
	const chart = el('div'); chart.className = 'fs-traffic-chart';
	const svg = svgNode('svg',{viewBox:'0 0 100 40',preserveAspectRatio:'none',class:'fs-spark',role:'img','aria-label':selected+' '+message('traffic')});
	svg.append(line(history,'rx','1',40),line(history,'tx','2',40));
	chart.append(svg); region.append(chart);
	// The line always spans the width, so say how much time it covers.
	const covered = Math.round(history.at(-1).at - history[0].at);
	const note = el('p', message('Showing the last {seconds} s', {seconds: covered})); note.className = 'fs-traffic-span';
	region.append(note);
	return region;
}

function widgetContent(row,data,ctx) {
	const {permissions,table} = ctx;
	if (row.type === 'quick-actions') {
		const nav = el('div'); nav.className = 'fs-qa-grid';
		for (const [grant,name,path] of links) if (permissions[grant]) {
			const link = pageLink(name,path); link.className = 'fs-qa'; link.prepend(glyph(quickIcons[grant] ?? 'info')); nav.append(link);
		}
		return nav.childElementCount ? nav : el('p',message('No management shortcuts are available for this credential.'));
	}
	if (!data) { const wait = el('p',message('Reading status…')); wait.className = 'fs-wempty'; return wait; }
	if (data.failed) { const bad = el('p',message('Status is unavailable. Refresh to try again.')); bad.className = 'fs-wempty'; return bad; }
	if (row.type === 'system') return data.render(data.info,data.live,row.size === 'lg' || row.detail === 'full',ctx.streaming(),data.update);
	if (data.packageBody) return data.packageBody;
	if (row.type === 'gateways') {
		const region = el('div'), measure = (n,unit)=>Number.isFinite(n) ? Number(n.toFixed(2))+unit : '—';
		const gateways = data.current.gateways;
		if (gateways.length) {
			const online = gateways.filter(item=>item.state === 'online').length;
			const latencies = gateways.map(item=>item.latency_ms).filter(Number.isFinite);
			const kpis = el('div'); kpis.className = 'fs-kpis';
			kpis.append(statTile(message('Online'),online+'/'+gateways.length,{icon:glyph('check'),tone:online === gateways.length ? 'pass' : 'warn'}),
				statTile(message('Latency'),latencies.length ? Number((latencies.reduce((a,b)=>a+b,0)/latencies.length).toFixed(2))+' ms' : '—',{icon:glyph('gauge'),tone:'info'}));
			region.append(kpis,table(['Gateway','State','Latency','Jitter','Loss'].map(label=>message(label)), gateways.map(item=>[
				item.name,message({online:'Online',degraded:'Degraded',down:'Down',offline:'Down'}[item.state] ?? item.state),measure(item.latency_ms,' ms'),measure(item.deviation_ms,' ms'),measure(item.loss_percent,'%')])));
		} else region.append(el('p',message('No gateways are configured.')));
		if (data.plots && row.showHistory) region.append(data.plots);
		region.append(pageLink(message('View gateway status'),'/status/gateways'));
		return region;
	}
	if (row.type === 'interfaces') {
		const only = row.only ? row.only.split(',') : null;
		const entries = data.filter(item => (!only || only.includes(item.name)) && (row.showDown || item.link?.state === 'up'));
		if (!entries.length) return el('p',message('No interfaces to show.'));
		return interfaceRows(entries,ctx);
	}
	if (row.type === 'traffic') return trafficContent(row,data,ctx);
	if (row.type === 'zfs') return data.render(data.value,row.size,ctx.scrub);
	if (row.type === 'storage') return data.render(data.value,row.all);
	if (row.type === 'openvpn') return data.render(data.value,row.size);
	if (row.type === 'ntp') return data.render(data.value,row.size);
	if (row.type === 'services') return data.render(data.value,row.size,data.context);
	if (row.type === 'ipsec') return data.render(data.value,row.size);
	if (row.type === 'captive-portal') return data.render(data.value,data.context);
	if (['log','carp','smart','installed-packages'].includes(row.type)) return data.render(data.value,row);
	if (row.type === 'thermal' || row.type === 'interface-stats') return data.render(data.value,row);
	if (row.type === 'dyndns' || row.type === 'wol') {
		const box = el('div');
		box.append(data.render(data.value,data.context), pageLink(row.type === 'wol' ? 'Wake-on-LAN' : 'Dynamic DNS',
			row.type === 'wol' ? '/services/wake-on-lan' : '/services/dynamic-dns'));
		return box;
	}
	if (data.state === 'stopped') return el('p',message('The DHCPv4 server is stopped.'));
	if (!data.leases?.length) return el('p',message('No leases on this page.'));
	const list = el('div'), kpis = el('div'); kpis.className = 'fs-kpis';
	kpis.append(statTile(message('Leases'),data.leases.length,{icon:glyph('leases'),tone:'info'}),
		statTile(message('Reserved'),data.leases.filter(item=>item.reserved).length,{icon:glyph('key'),tone:'neutral'}));
	list.append(kpis,table(['IP address','Hostname','Type'], data.leases.map(item=>[item.address,item.hostname ?? '',item.reserved ? 'Reserved' : 'Dynamic'])),
		pageLink('View all leases','/status/dhcp-leases'));
	return list;
}

function countFor(row,data) {
	if (!data || data.failed || data.packageBody) return '';
	if (row.type === 'interfaces') return data.filter(item=>item.link?.state === 'up').length+'/'+data.length;
	if (row.type === 'dhcp-leases') return data.leases?.length ? String(data.leases.length) : '';
	if (row.type === 'gateways') return data.current?.gateways?.length ? String(data.current.gateways.length) : '';
	return '';
}

function layoutForm(api,signal,operation,descriptor,title,computed,update,busy) {
	const form = el('form'), submit = el('button',title);
	submit.type='submit'; submit.disabled=true; form.append(submit,errorOutput('widgets'),errorOutput());
	const reset = operation === 'resetDashboardLayout';
	if (reset) style(submit, 'button.danger');
	else form.dataset.layoutSave='';
	registerForm(form,{descriptor,signal,computed,
		confirmation:reset ? ()=>message('Reset the dashboard to its default layout?') : undefined,
		async execute(values) {
			busy?.(true);
			try {
				const result = await api.request(descriptor.path,{method:descriptor.method,command:operation,body:values,signal});
				if (!signal.aborted) update(result);
			} finally {
				busy?.(false);
			}
		}});
	return form;
}

export async function accountDashboardReset(content,api,signal,descriptor) {
	const section = el('section');
	section.className = 'account-form';
	section.append(el('h2',message('Dashboard')));
	const explanation = el('p');
	explanation.dataset.field = ''; style(explanation, 'field');
	explanation.append(el('b',message('Layout')),el('span',message('Put the widgets and their settings back to the default layout.')));
	const footer = el('footer'), notice = el('p');
	notice.setAttribute('role','status');
	section.append(explanation,footer);
	content.append(section);
	try {
		const layout = await api.request(layoutPath,{signal});
		if (signal.aborted) return;
		let revision = layout.revision;
		footer.append(layoutForm(api,signal,'resetDashboardLayout',descriptor,message('Reset my dashboard'),{revision:()=>revision},result=>{
			revision = result.revision;
			notice.textContent = message('Your dashboard is back to the default layout.');
		}),notice);
	} catch {
		if (!signal.aborted) { notice.textContent = message('Dashboard layout is unavailable. Refresh to try again.'); footer.append(notice); }
	}
}

function action(label,iconName,activate,kind='secondary') {
	const control = button(label,activate,kind);
	control.prepend(glyph(iconName));
	control.classList.remove('btn-sm');
	return control;
}

export async function dashboardPage(content,api,signal,permissions,table,startsLive,orderedInterfaces) {
	const [initial,registry] = await Promise.all([api.request(layoutPath,{signal}), api.request('/api/v1/forms',{signal})]);
	if (signal.aborted) return;
	let draft = initial, widgets = structuredClone(initial.widgets), editing = false, live = startsLive, dragging = null, unsaved = false, focusAfter = null;
	const operations = registry.operations;
	const data = new Map(), pending = new Map(), refreshed = new Map();
	let systemInfo = null;
	let gatewayHistory = null;
	let nics = null;
	const ctx = {permissions,table,tabs:new Map(),history:new Map(),last:new Map(),redraw:row=>redrawBody(row),scrub:scrubControl,streaming:()=>live};
	const dash = el('div'), actions = el('div'), editbar = el('div'), catalogue = el('dialog'), grid = el('div'), notice = el('p');
	dash.className = 'fs-dash'; actions.className = 'fs-dash-actions'; editbar.className = 'fs-dash-editbar'; catalogue.className = 'fs-drawer';
	catalogue.setAttribute('aria-labelledby','fs-catalogue-title');
	// The Add widget catalogue is the shared drawer (Bootstrap Drawer): Esc, a backdrop click and the close button shut it.
	const catalogueDrawer = drawer({dialog:catalogue, keep:true});
	grid.className = 'fs-grid'; notice.setAttribute('role','status'); notice.className = 'fs-dash-notice';
	dash.append(editbar,notice,grid,catalogue);
	const slot = document.querySelector('[data-page-actions]');
	if (slot) { slot.prepend(actions); signal.addEventListener('abort',()=>actions.remove(),{once:true}); } else dash.prepend(actions);
	content.append(dash);

	// Masonry: each card spans as many 6px rows as its height needs.
	const observer = new ResizeObserver(entries=>{
		for (const entry of entries) entry.target.style.gridRowEnd = 'span '+Math.max(1,Math.ceil((entry.target.offsetHeight+GAP)/ROW));
	});
	signal.addEventListener('abort',()=>observer.disconnect(),{once:true});


	// Scrub now on the ZFS widget: the shared command form with its confirmation; a running scrub or resilver offers none.
	function scrubControl(pool) {
		const descriptor = operations.scrubZfsPool;
		if (!descriptor || pool.scrub?.state === 'running' || !['ONLINE','DEGRADED'].includes(pool.health)) return null;
		const form = el('form'), submit = el('button',message('Scrub now'));
		submit.type = 'submit'; submit.setAttribute('aria-label',message('Scrub now')+' '+pool.name);
		submit.prepend(glyph('refresh'));
		form.className = 'fs-zfs-scrub'; form.append(submit,errorOutput());
		registerForm(form,{descriptor,signal,computed:{pool:()=>pool.name},confirmation:()=>message(descriptor.confirmation),
			async execute(body) {
				await api.request(descriptor.path,{method:descriptor.method,command:'scrubZfsPool',body,signal});
				if (!signal.aborted) refresh('zfs');
			}});
		return form;
	}
	function body(row) { return widgetContent(row,data.get(row.type),ctx); }
	function cards(type) { return [...grid.querySelectorAll('[data-type="'+type+'"]')]; }
	function paint(row,card) {
		const region = card.querySelector('.fs-widget-body');
		region?.replaceChildren(body(row));
		const count = card.querySelector('.fs-widget-count'), text = countFor(row,data.get(row.type));
		if (count) { count.textContent = text; count.hidden = text === ''; }
	}
	function redrawBody(row) {
		const card = grid.querySelector('[data-widget="'+row.id+'"]');
		if (card && !row.collapsed) paint(row,card);
	}
	function sampleNics(list) {
		const now = Date.now()/1000;
		for (const item of list) {
			const counters = item.counters;
			if (counters?.in_bytes == null || counters?.out_bytes == null) continue;
			const previous = ctx.last.get(item.name);
			ctx.last.set(item.name,{at:now,device:item.device,rx:counters.in_bytes,tx:counters.out_bytes});
			if (!previous || previous.device !== item.device || now-previous.at < .2 || counters.in_bytes < previous.rx || counters.out_bytes < previous.tx) continue;
			const elapsed = now-previous.at;
			item.rate = {rx:(counters.in_bytes-previous.rx)/elapsed,tx:(counters.out_bytes-previous.tx)/elapsed};
			const points = ctx.history.get(item.name) ?? [];
			points.push({...item.rate,at:now});
			while (points.length > HISTORY_POINTS || now-points[0].at > HISTORY_SECONDS) points.shift();
			ctx.history.set(item.name,points);
		}
	}
	function readNics() {
		if (!nics || Date.now()-nics.at > 1500) {
			const request = api.request('/api/v1/status/nics',{signal}).then(list=>{ sampleNics(list); return list; });
			nics = {at:Date.now(),request};
			request.catch(()=>{ if (nics?.request === request) nics = null; });
		}
		return nics.request;
	}
	async function read(type,requestSignal) {
		const meta=draft.catalogue[type];
		if (meta?.package) {
			if (!/^[a-z][a-z0-9-]{0,47}$/.test(meta.module) || !/^[a-z][a-z0-9-]{0,47}$/.test(meta.package)) throw new Error('Invalid package widget.');
			const [detail,module]=await Promise.all([api.request('/api/v1/packages/'+meta.package,{signal:requestSignal}),
				import('/assets/packages/'+meta.module+'/page.js')]);
			if (requestSignal.aborted) return null;
			const packageBody=module.renderWidget(detail.values);
			if (!(packageBody instanceof HTMLElement)) throw new Error('Invalid package widget content.');
			packageBody.append(pageLink(detail.title,meta.page));
			return {packageBody};
		}
		if (type === 'system') {
			const currentInfo = systemInfo && Date.now()-systemInfo.at<60000;
			const [info,live,renderer,update]=await Promise.allSettled([
				currentInfo ? systemInfo.value : api.request(registry.reads.systemInfo.path,{signal:requestSignal}),
				api.request(registry.reads.systemMetrics.path,{signal:requestSignal}),import('../status/system.js'),
				// The update notice needs the update grant; without it the row is simply absent.
				operations.checkSystemUpdate ? api.request('/api/v1/system/update',{signal:requestSignal}) : Promise.reject(new Error('no grant')),
			]);
			if (requestSignal.aborted) return null;
			if (!currentInfo && info.status==='fulfilled') systemInfo={at:Date.now(),value:info.value};
			if (renderer.status!=='fulfilled') throw new Error('System display is unavailable.');
			return {info:info.value,live:live.value,render:renderer.value.systemWidget,update:update.status==='fulfilled' ? update.value : null};
		}
		if (type === 'interfaces') return orderedInterfaces(await readNics(), item => item.description || item.name);
		if (type === 'traffic') return readNics();
		if (type === 'zfs' || type === 'storage') {
			const [value,module] = await Promise.all([api.request(registry.reads[type === 'zfs' ? 'zfsStatus' : 'storageStatus'].path,{signal:requestSignal}),
				import('../status/storage.js')]);
			return {value,render:type === 'zfs' ? module.zfsWidget : module.storageWidget};
		}
		if (type === 'openvpn') {
			const [value,module] = await Promise.all([api.request(registry.reads.openvpnStatus.path,{signal:requestSignal}),import('../status/openvpn-widget.js')]);
			return {value,render:module.openVpnWidget};
		}
		if (type === 'ntp') {
			const [value,module] = await Promise.all([api.request('/api/v1/status/ntp',{signal:requestSignal}),import('../status/ntp.js')]);
			return {value,render:module.ntpWidget};
		}
		if (type === 'services') {
			const [value,module] = await Promise.all([api.request('/api/v1/status/services',{signal:requestSignal}),import('../shared/services-widget.js')]);
			return {value,render:module.servicesWidget,context:{api,operations,signal:requestSignal,reload:()=>refresh('services')}};
		}
		if (type === 'ipsec') {
			const [value,module] = await Promise.all([api.request('/api/v1/status/ipsec',{signal:requestSignal}),import('../status/ipsec.js')]);
			return {value,render:module.ipsecWidget};
		}
		if (type === 'dyndns') {
			const [value,module] = await Promise.all([api.request('/api/v1/services/dynamic-dns',{signal:requestSignal}),import('../services/dynamic-dns.js')]);
			return {value,render:module.dynamicDnsWidget};
		}
		if (type === 'wol') {
			const [value,module] = await Promise.all([api.request('/api/v1/services/wake-on-lan',{signal:requestSignal}),import('../services/wake-on-lan.js')]);
			return {value,render:module.wakeOnLanWidget,context:{api,operations}};
		}
		if (type === 'captive-portal') {
			const module = await import('../status/captive-portal.js');
			return {value:await module.portalWidgetData(api,requestSignal),render:module.portalWidget,context:{api,operations,signal:requestSignal}};
		}
		if (type === 'log') {
			const [module,row] = [await import('../status/dashboard-widgets.js'),widgets.find(item=>item.type === 'log') ?? {}];
			return {value:await module.logData(api,registry.reads.firewallLogs,row,requestSignal),render:module.logWidget};
		}
		if (type === 'carp') {
			const [value,module] = await Promise.all([api.request('/api/v1/status/carp',{signal:requestSignal}),import('../status/dashboard-widgets.js')]);
			return {value,render:module.carpWidget};
		}
		if (type === 'thermal') {
			const [value,module] = await Promise.all([api.request(registry.reads.systemMetrics.path,{signal:requestSignal}),import('../status/dashboard-widgets.js')]);
			return {value,render:module.thermalWidget};
		}
		if (type === 'interface-stats') {
			const [value,module] = await Promise.all([readNics(),import('../status/dashboard-widgets.js')]);
			return {value,render:module.interfaceStatsWidget};
		}
		if (type === 'smart') {
			const module = await import('../status/dashboard-widgets.js');
			return {value:await module.smartData(api,registry.reads.smart,requestSignal),render:module.smartWidget};
		}
		if (type === 'installed-packages') {
			const [value,module] = await Promise.all([api.request('/api/v1/system/packages',{signal:requestSignal}),import('../status/dashboard-widgets.js')]);
			return {value,render:module.packagesWidget};
		}
		if (type === 'dhcp-leases') return api.request(registry.reads.dhcpLeases.path,{
			signal:requestSignal,query:new URLSearchParams({limit:widgets.find(item=>item.type === 'dhcp-leases')?.limit ?? '12'})});
		const current = await api.request(registry.reads.gatewayStatus.path,{signal:requestSignal});
		if (registry.reads.gatewayHistory && (!gatewayHistory || Date.now()-gatewayHistory.at>=60000)) {
			try {
				const [history,module] = await Promise.all([
					api.request(registry.reads.gatewayHistory.path,{signal:requestSignal,query:new URLSearchParams({range:'1h'})}),import('../status/gateways.js')]);
				if (!requestSignal.aborted) gatewayHistory={at:Date.now(),plots:module.gatewaySparklines(history,requestSignal)};
			} catch {
				if (!requestSignal.aborted) gatewayHistory={at:Date.now(),plots:el('p',message('Gateway history is unavailable.'))};
			}
		}
		return {current,plots:gatewayHistory?.plots};
	}
	function dots(type,state) { for (const dot of grid.querySelectorAll('[data-type="'+type+'"] .fs-live-dot')) dot.dataset.state = state; }
	function refresh(type) {
		if (type === 'quick-actions' || pending.has(type)) return;
		const request = new AbortController(), requestSignal = AbortSignal.any([signal,request.signal]);
		pending.set(type,request);
		dots(type,'loading');
		read(type,requestSignal).then(result=>{if (!requestSignal.aborted) data.set(type,result);})
		.catch(()=>{if (!requestSignal.aborted) data.set(type,{failed:true});}).finally(()=>{
			if (pending.get(type) !== request) return;
			pending.delete(type);
			if (requestSignal.aborted) return;
			refreshed.set(type,Date.now());
			dots(type,data.get(type)?.failed ? 'error' : 'ok');
			for (const row of widgets.filter(item=>item.type === type)) {
				const card = grid.querySelector('[data-widget="' + row.id + '"]');
				if (!card) continue;
				if (row.collapsed) { const count = card.querySelector('.fs-widget-count'), text = countFor(row,data.get(type)); count.textContent = text; count.hidden = text === ''; }
				else paint(row,card);
			}
		});
	}
	function refreshVisible(force=false,scheduled=false) {
		const shown = widgets.filter(row=>!row.collapsed), types = new Set(shown.map(row=>row.type));
		for (const [type,request] of pending) if (!types.has(type)) { request.abort(); pending.delete(type); }
		if (signal.aborted) return;
		for (const type of types) {
			// Copies of one type share a reading, so the quickest scheduled widget sets the pace; Off widgets never schedule.
			const seconds = shown.filter(row=>row.type === type).map(row=>widgetInterval(row,draft.catalogue[type])).filter(value=>value > 0);
			const due = seconds.length > 0 && Date.now()-(refreshed.get(type) ?? 0) >= Math.min(...seconds)*1000;
			if (!data.has(type) || (live && (force || (scheduled && due)))) refresh(type);
		}
	}
	// A change from a widget menu is saved at once; the widget's options button gets the focus back afterwards.
	function changed(focusId=null) {
		unsaved = true;
		focusAfter = focusId;
		render();
		void runRegisteredForm(editbar.querySelector('[data-layout-save]'));
	}
	function move(id,index) {
		const previous = widgets.findIndex(row=>row.id === id);
		if (previous < 0 || index < 0 || index >= widgets.length || previous === index) return;
		widgets.splice(index,0,widgets.splice(previous,1)[0]); changed(id);
	}
	// The widget "..." menu: REFRESH and SIZE radios, Settings, Move, Collapse, Remove. It is the shared popupMenu (Bootstrap Menu):
	// roving focus over the items of both groups, Esc and outside click close it, choosing an item gives the focus back to the button.
	function menu(row,index) {
		const meta = draft.catalogue[row.type];
		const panel = el('div'); panel.className = 'fs-wmenu'; panel.id = 'menu-'+row.id;
		const item = (label,iconName,activate,{radio=false,checked=false,disabled=false,danger=false,id}={}) => {
			const control = el('button'); control.type = 'button'; control.dataset.unstyled = '';
			control.className = 'fs-wmenu-item menu-item'+(danger ? ' is-danger' : ''); control.disabled = disabled;
			control.setAttribute('role',radio ? 'menuitemradio' : 'menuitem');
			if (radio) control.setAttribute('aria-checked',String(checked));
			if (id) control.dataset.item = id;
			control.append(glyph(iconName),el('span',label));
			control.lastChild.className = 'fs-wmenu-label';
			if (radio) { const mark = glyph('check'); mark.classList.add('fs-wmenu-mark'); control.append(mark); }
			control.addEventListener('click',activate);
			return control;
		};
		const group = (title,...items) => {
			const box = el('div'), head = el('div',title);
			box.setAttribute('role','group'); head.className = 'fs-wmenu-h'; head.id = panel.id+'-'+title.toLowerCase().replaceAll(/\W+/g,'-');
			box.setAttribute('aria-labelledby',head.id); box.append(head,...items);
			return box;
		};
		const rule = () => { const line = el('hr'); line.className = 'menu-divider'; line.setAttribute('role','separator'); return line; };
		if (row.type !== 'quick-actions') {
			const fallback = meta.every ?? 30, active = row.refresh ?? fallback;
			const options = [...new Set([...draft.refresh,fallback])].sort((a,b)=>a-b);
			panel.append(group(message('Refresh'),...options.map(seconds=>item(refreshLabel(seconds),seconds === 0 ? 'pause' : 'clock',()=>{
				if (seconds === active) return;
				if (seconds === fallback) delete row.refresh; else row.refresh = seconds;
				changed(row.id);
			},{radio:true,checked:seconds === active,id:'refresh-'+seconds}))),rule());
		}
		panel.append(group(message('Size'),...meta.sizes.map(value=>item(message(sizes[value]),'expand',()=>{
			if (value === row.size) return;
			row.size = value; changed(row.id);
		},{radio:true,checked:value === row.size,id:'size-'+value}))),rule());
		if (Object.keys(meta.settings ?? {}).length) panel.append(item(message('Settings')+'…','sliders',()=>{ void openSettings(row); },{id:'settings'}));
		panel.append(
			item(message('Move earlier'),'arrow-up',()=>move(row.id,index-1),{disabled:index === 0,id:'earlier'}),
			item(message('Move later'),'arrow-down',()=>move(row.id,index+1),{disabled:index === widgets.length-1,id:'later'}),
			item(message(row.collapsed ? 'Expand' : 'Collapse'),row.collapsed ? 'chevron-down' : 'chevron-up',()=>{row.collapsed = !row.collapsed;changed(row.id);},{id:'collapse'}),
			rule(),
			item(message('Remove widget'),'delete',()=>{
				const neighbour = widgets[index+1]?.id ?? widgets[index-1]?.id ?? null;
				widgets.splice(index,1); changed(neighbour);
			},{danger:true,id:'remove'}));
		return panel;
	}
	function widgetButton(id) {
		const card = grid.querySelector('[data-widget="'+id+'"]');
		return card?.querySelector('[data-more]') ?? card?.querySelector('.fs-widget-title');
	}
	function focusButton(id) { widgetButton(id)?.focus(); }
	// Per-widget settings come from the catalogue schema (kind bool, enum, name or names), so a new setting is data, not code.
	async function openSettings(row) {
		const meta = draft.catalogue[row.type];
		let known = [];
		try { known = orderedInterfaces(await readNics(),item=>item.description || item.name).map(item=>[item.name,item.description || item.name]); }
		catch { known = []; }
		if (signal.aborted) return;
		const title = el('h2',message('{title} settings',{title:meta.title})), fields = el('div'), foot = el('footer');
		// The opener (the widget's "..." button) gets the focus back; a save rebuilds the grid, which then focuses the new button.
		const settings = modal({className:'fs-wdialog', host:dash, signal, restore:()=>widgetButton(row.id)});
		const dialog = settings.dialog;
		title.id = 'wsettings-'+row.id; settings.labelBy(title);
		fields.className = 'fs-wdialog-fields'; foot.className = 'fs-wdialog-foot';
		const readers = [];
		for (const [key,setting] of Object.entries(meta.settings)) {
			const label = message(setting.label), choices = setting.source === 'interfaces' ? known : (setting.choices ?? []);
			if (setting.kind === 'bool') {
				const box = toSwitch(el('input')); box.type = 'checkbox'; box.checked = row[key]; box.dataset.setting = key;
				const field = el('label'); field.className = 'fs-wdialog-check'; field.append(box,el('span',label)); fields.append(field);
				readers.push(()=>{ row[key] = box.checked; });
			} else if (setting.kind === 'names') {
				const chosen = row[key] ? row[key].split(',') : known.map(([name])=>name);
				const set = el('fieldset'), legend = el('legend',label), boxes = [];
				set.className = 'fs-wdialog-list'; set.append(legend);
				for (const [name,text] of known) {
					const box = el('input'); box.type = 'checkbox'; box.value = name; box.checked = chosen.includes(name); boxes.push(box);
					const field = el('label'); field.className = 'fs-wdialog-check'; field.append(box,el('span',text)); set.append(field);
				}
				if (!known.length) set.append(el('p',message('No interfaces to show.')));
				fields.append(set);
				readers.push(()=>{
					const picked = boxes.filter(box=>box.checked).map(box=>box.value);
					row[key] = picked.length === 0 || picked.length === boxes.length || picked.length > setting.max ? '' : picked.join(',');
				});
			} else {
				const select = el('select'), field = el('label'); select.dataset.setting = key;
				const options = setting.kind === 'name' ? [['',message('First available')],...choices] : choices.map(([value,text])=>[value,message(text)]);
				if (setting.kind === 'name' && row[key] && !options.some(([value])=>value === row[key])) options.push([row[key],row[key]]);
				for (const [value,text] of options) select.add(new Option(text,value));
				select.value = row[key]; select.setAttribute('aria-label',label); field.className = 'fs-wdialog-field'; field.append(el('span',label),select); fields.append(field);
				readers.push(()=>{ row[key] = select.value; });
			}
		}
		const cancel = button(message('Cancel'),()=>settings.close(),'secondary');
		const save = button(message('Save'),()=>{
			const before = JSON.stringify(row);
			for (const read of readers) read();
			const changedNow = JSON.stringify(row) !== before;
			settings.close();
			if (changedNow) changed(row.id);
		},'');
		foot.append(cancel,save);
		const head = el('header'); head.className = 'fs-wdialog-head'; head.append(title);
		dialog.append(head,fields,foot);
		settings.open('input,select');
	}
	function card(row,index) {
		const meta = draft.catalogue[row.type];
		const article = el('article'), head = el('header'), title = el('h2',meta.title);
		article.className = 'fs-widget'+(row.collapsed ? ' is-collapsed' : '');
		article.dataset.widget = row.id; article.dataset.type = row.type; article.dataset.size = row.size;
		article.dataset.tone = widgetTones[row.type] ?? 'neutral';
		article.setAttribute('aria-labelledby','widget-'+row.id);
		head.className = 'fs-widget-head';
		title.id = 'widget-'+row.id; title.tabIndex = -1; title.className = 'fs-widget-title';
		const grip = el('span'); grip.className = 'fs-widget-grip'; grip.append(glyph('grip'));
		const tile = el('span'); tile.className = 'fs-widget-icon'; tile.append(glyph(widgetIcons[row.type] ?? 'package'));
		const count = el('span'); count.className = 'fs-widget-count'; count.hidden = true;
		const dot = el('span'); dot.className = 'fs-live-dot'; dot.dataset.state = pending.has(row.type) ? 'loading' : data.has(row.type) ? (
			data.get(row.type)?.failed ? 'error' : 'ok') : 'idle';
		dot.setAttribute('aria-hidden','true');
		const tools = el('div'); tools.className = 'fs-widget-tools fs-wtools';
		head.append(grip,tile,title,count,dot,tools);
		if (row.type !== 'quick-actions') {
			const reload = el('button'); reload.type = 'button'; reload.className = 'fs-icon-btn'; reload.append(glyph('refresh'));
			reload.setAttribute('aria-label',message('Refresh {title}',{title:meta.title}));
			reload.addEventListener('click',()=>{ if (pending.has(row.type)) return; refresh(row.type); });
			tools.append(reload);
		}
		if (operations.saveDashboardLayout) {
			const more = el('button'); more.type = 'button'; more.className = 'fs-icon-btn'; more.append(glyph('more'));
			more.setAttribute('aria-label',message('Options for {title}',{title:meta.title})); more.dataset.more = '';
			const panel = menu(row,index);
			tools.append(more,panel);
			popupMenu(more,panel,{label:message('Options for {title}',{title:meta.title})});
		}
		article.append(head);
		if (editing) {
			head.draggable = true;
			head.addEventListener('dragstart',event=>{dragging=row.id;event.dataTransfer.setData('text/plain',row.id);});
			head.addEventListener('dragend',()=>{dragging=null;});
			article.addEventListener('dragover',event=>{if(dragging)event.preventDefault();});
			article.addEventListener('drop',event=>{if(dragging){event.preventDefault();move(dragging,index);dragging=null;}});
		}
		if (!row.collapsed) { const region = el('div'); region.className = 'fs-widget-body dashboard-body'; article.append(head,region); }
		return article;
	}
	function renderCatalogue() {
		const head = el('header'), title = el('h2',message('Add widget')), close = el('button');
		title.id = 'fs-catalogue-title'; close.type = 'button'; close.className = 'fs-icon-btn'; close.append(glyph('close'));
		close.setAttribute('aria-label',message('Close')); close.addEventListener('click',()=>catalogueDrawer.close());
		head.className = 'fs-drawer-head'; head.append(title,close);
		const bodyNode = el('div'); bodyNode.className = 'fs-drawer-body';
		const groups = new Map();
		for (const [type,meta] of Object.entries(draft.catalogue).sort((a,b)=>a[1].title.localeCompare(b[1].title))) {
			const category = meta.category ?? (type === 'quick-actions' ? 'System' : 'Network');
			if (!groups.has(category)) {
				const group = el('div'); group.className = 'fs-cat-group'; group.append(el('h3',category)); group.firstChild.className = 'fs-cat-title';
				const list = el('div'); list.className = 'fs-cat-list'; group.append(list); group.list = list; groups.set(category,group);
			}
			const add = el('button'); add.type = 'button'; add.dataset.unstyled = ''; add.className = 'fs-cat-item'; add.dataset.tone = widgetTones[type] ?? 'neutral';
			const tile = el('span'); tile.className = 'fs-cat-icon fs-widget-icon'; tile.append(glyph(widgetIcons[type] ?? 'package'));
			const text = el('span'); text.className = 'fs-cat-text'; text.append(el('strong',meta.title),el('small',meta.description));
			const plus = el('span'); plus.className = 'fs-cat-add'; plus.append(glyph('add'));
			add.append(tile,text,plus);
			add.addEventListener('click',()=>{
				const row = {id:crypto.randomUUID().replaceAll('-',''),type,size:meta.size,collapsed:false};
				for (const [key,setting] of Object.entries(meta.settings ?? {})) row[key] = setting.default;
				widgets.push(row); catalogueDrawer.close(); changed(row.id);
			});
			add.setAttribute('aria-label',meta.title);
			add.disabled = widgets.length >= 64 || (!meta.copies && widgets.some(row=>row.type === type));
			groups.get(category).list.append(add);
		}
		bodyNode.append(...groups.values());
		catalogue.replaceChildren(head,bodyNode);
	}
	function saveForm(operation,title) {
		return layoutForm(api,signal,operation,operations[operation],title,{revision:()=>draft.revision,widgets:()=>widgets},result=>{
			draft = result; widgets = structuredClone(result.widgets); unsaved = false; catalogueDrawer.close();
			if (operation === 'resetDashboardLayout') editing = false;
			notice.textContent = operation === 'resetDashboardLayout' ? 'Default layout restored.' : 'Dashboard layout saved.';
			render();
		},state=>{
				actions.inert = editbar.inert = catalogue.inert = grid.inert = state;
				// The grid is inert while saving, so the focus can only return afterwards.
				if (!state && focusAfter) { focusButton(focusAfter); focusAfter = null; }
			});
	}
	function render() {
		actions.replaceChildren(); editbar.replaceChildren(); grid.replaceChildren(); observer.disconnect();
		dash.classList.toggle('fs-dash-editing',editing); dash.classList.toggle('fs-live-paused',!live);
		const addWidget = kind => addButton(message('Add widget'), () => { renderCatalogue(); catalogueDrawer.open(); }, kind);
		if (operations.saveDashboardLayout) {
			actions.append(addWidget());
			const edit = action(message('Edit layout'),'edit',()=>{
				if (editing) { if (!unsaved) { editing = false; render(); } } else { editing = true; render(); }
			});
			edit.setAttribute('aria-pressed',String(editing)); edit.dataset.fsDashEdit = ''; actions.append(edit);
			if (editing) {
				const hint = el('span',message('Drag a widget by its header to move it, or use its menu. Changes are saved as you go.'));
				editbar.append(glyph('grip'),hint);
				const done = action(message('Done'),'check',()=>{editing=false;render();});
				done.disabled = unsaved;
				editbar.append(done,saveForm('resetDashboardLayout','Reset to default'));
			}
			// A menu change saves at once, whether or not the layout is in edit mode.
			if (unsaved) editbar.append(saveForm('saveDashboardLayout','Save layout'));
			renderCatalogue();
		}
		const toggle = action(message(live ? 'Live' : 'Paused'),live ? 'play' : 'pause',()=>{
			live=!live;
			if (live) refreshVisible(true);
			else for (const [type,request] of pending) {
				if (data.has(type)) { request.abort(); pending.delete(type); }
			}
			render();
		});
		toggle.classList.add('fs-live-toggle');
		toggle.title = message(live ? 'Pause live updates' : 'Resume live updates');
		toggle.setAttribute('aria-label',toggle.title);
		actions.append(toggle);
		for (const [index,row] of widgets.entries()) {
			const article = card(row,index);
			grid.append(article); observer.observe(article);
			const count = article.querySelector('.fs-widget-count'), text = countFor(row,data.get(row.type));
			if (count && text) { count.textContent = text; count.hidden = false; }
			if (!row.collapsed) article.querySelector('.fs-widget-body').replaceChildren(body(row));
		}
		if (!widgets.length) {
			const empty = emptyState(message('No widgets are displayed.'), undefined, operations.saveDashboardLayout ? addWidget('secondary') : undefined);
			empty.classList.add('fs-dash-empty');
			grid.append(empty);
			observer.observe(empty);
		}
		if (focusAfter) focusButton(focusAfter);
		refreshVisible();
	}
	render();
	const timer = setInterval(()=>{if(live && !document.hidden)refreshVisible(false,true);},1000);
	signal.addEventListener('abort',()=>clearInterval(timer),{once:true});
}
