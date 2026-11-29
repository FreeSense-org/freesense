/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {registerForm} from '../shared/commands.js';
import {badge, emptyState, toolbar} from '../shared/ui.js';
import {diagnosticPage, node} from '../shared/diagnostic-filters.js';

const label = state => state[0].toUpperCase() + state.slice(1);
const measure = (value,unit) => value === null ? '—' : Number(value.toFixed(2)) + unit;

function rowCells(row) {
	const name=node('div',row.name);
	if (row.default) name.append(node('div','Default IPv'+row.family,'quiet'));
	const iface=node('div',row.role.toUpperCase());
	if (row.device) iface.append(node('div',row.device,'quiet'));
	const state=node('div');
	state.append(badge(label(row.state),{online:'pass',degraded:'warn',down:'block'}[row.state] ?? 'neutral'));
	if (row.reason && row.reason.toLowerCase() !== row.state) state.append(node('div',row.reason,'quiet'));
	return [name,iface,row.gateway,row.state==='disabled' ? '—' : row.monitor,
		measure(row.latency_ms,' ms'),measure(row.deviation_ms,' ms'),measure(row.loss_percent,'%'),state,row.description];
}

function statusLink(label, path) {
	const link = node('a',label);
	link.href = path;
	link.dataset.page = '';
	return link;
}

export async function gatewayGroupStatusPage(content,api,signal,permissions,table,facts) {
	if (permissions.gatewayGroups || permissions.gatewayGroupEditor) {
		const actions = toolbar();
		actions.append(statusLink('Configure gateway groups','/system/routing/groups'+(permissions.gatewayGroups ? '' : '/edit')));
		content.append(actions);
	}
	const feedback = node('p'); feedback.setAttribute('role','status');
	const summary = node('div'), groups = node('div');
	groups.dataset.gatewayGroupStatus = '';
	content.append(feedback,summary,groups);
	const {reads} = await api.request('/api/v1/forms',{signal});
	if (signal.aborted) return;
	const path = reads.gatewayGroupStatus.path;
	try {
		const data = await api.request(path,{signal});
		if (signal.aborted) return;
		feedback.textContent = data.pending ? 'Saved gateway group changes are awaiting approval.' : '';
		const counts = [['Groups',data.groups.length],['Members online',data.counts.online],['Members degraded',data.counts.degraded],['Members down',data.counts.down]];
		for (const key of ['pending','absent','stale','unavailable']) {
			if (data.counts[key]) counts.push(['Members '+key,data.counts[key]]);
		}
		summary.replaceChildren(facts(counts));
		groups.replaceChildren();
		if (!data.groups.length) groups.append(node('p','No gateway groups are approved.'));
		for (const [index,group] of data.groups.entries()) {
			const panel = node('section'), heading = node('h2',group.name);
			heading.id = 'gateway-status-group-'+index;
			panel.setAttribute('aria-labelledby',heading.id);
			panel.append(heading,node('p',label(group.state)+' · '+(group.tier===null ? 'No tier selected' : 'Selected tier '+group.tier)));
			if (group.description) panel.append(node('p',group.description));
			const rows = group.members.map(member => {
				const gateway = data.gateways[member.gateway], name = node('div',gateway.name), state = node('div',label(gateway.state));
				if (gateway.description) name.append(node('div',gateway.description));
				state.append(node('div',gateway.reason));
				if (gateway.sampled_at !== null) {
					const time = node('time',new Date(gateway.sampled_at*1000).toLocaleString());
					time.dateTime = new Date(gateway.sampled_at*1000).toISOString();
					time.title = 'Last gateway observation'; state.append(time);
				}
				return ['Tier '+member.tier+(member.selected ? ' · Selected' : ''),name,gateway.address,
					gateway.role.toUpperCase()+' ('+gateway.device+')',gateway.source ?? '—',state];
			});
			panel.append(table(['Tier','Gateway','Address','Interface','Source','Status'],rows));
			groups.append(panel);
		}
	} catch (error) {
		if (!signal.aborted) {
			summary.replaceChildren(); groups.replaceChildren(); feedback.textContent = error.message;
		}
	}
}

export async function gatewayStatusPage(content,api,signal,permissions,table,facts) {
	if (permissions.gateways || permissions.gatewayEditor) {
		const link=node('a','Configure gateways');
		link.href='/system/routing/gateways'+(permissions.gateways ? '' : '/edit'); link.dataset.page='';
		content.append(link);
	}
	const options={key:'gatewayStatus',page:'/status/gateways',legend:'Filter gateways',loading:'Reading gateway observations…',
		followInterval:15000,labels:{state:'Monitor state',filter:'Search gateways'}};
	await diagnosticPage(content,api,signal,options,(result,devices,summary,results,progress) => {
		const counts=Object.entries(result.counts).filter(([state,count]) => ['online','degraded','down'].includes(state) || count);
		summary.replaceChildren(facts(counts.map(([state,count])=>[label(state),count])));
		results.replaceChildren();
		if (result.gateways.length) results.append(table(['Name','Interface','Gateway','Monitor','Round-trip time',
			'RTT deviation','Packet loss','Status','Description'],result.gateways.map(rowCells)));
		else results.append(emptyState(result.total ? 'No gateways match these filters.' : 'No gateways are configured.'));
		progress.textContent=result.sampled_at===null ? 'No observation has been recorded.' : 'Last observation: '+new Date(result.sampled_at*1000).toLocaleString();
	});
	if (!signal.aborted) await gatewayHistoryPanel(content,api,signal);
}

const intervals = {'10m':'10 minutes','1h':'1 hour','24h':'24 hours','7d':'7 days','30d':'30 days'};

function plot(values, title, unit, width, height) {
	const canvas = node('canvas');
	canvas.width = width; canvas.height = height; canvas.dataset.sparkline = '';
	const known = values.filter(Number.isFinite);
	const caption = known.length
		? title+' ranges from '+measure(Math.min(...known),unit)+' to '+measure(Math.max(...known),unit)+'. '+known.length+' measured intervals out of '+values.length+'.'
		: title+' has no measurements in this window.';
	canvas.setAttribute('role','img'); canvas.setAttribute('aria-label',caption); canvas.title=caption;
	const ctx=canvas.getContext('2d');
	const top = Math.max(1,...known);
	let previous = null;
	// A canvas takes no light-dark() or var(): read the colour the browser resolved for a styled element instead.
	const ink = node('span'); ink.style.color='var(--accent)'; document.body.append(ink);
	ctx.strokeStyle=ctx.fillStyle=getComputedStyle(ink).color; ink.remove();
	ctx.lineWidth=2;
	for (const [i,value] of values.entries()) {
		if (!Number.isFinite(value)) { previous=null; continue; }
		const x=2+(width-4)*i/Math.max(1,values.length-1), y=height-2-(height-4)*value/top;
		if (previous) {
			ctx.beginPath(); ctx.moveTo(...previous); ctx.lineTo(x,y); ctx.stroke();
		} else ctx.fillRect(x-1,y-1,2,2);
		previous=[x,y];
	}
	return canvas;
}

export function gatewaySparklines(data) {
	const rows=node('div');
	const entries=Object.entries(data.gateways);
	if (!entries.length) rows.append(node('p','No gateway history in this window.'));
	for (const [name,series] of entries) {
		const row=node('div'); row.append(node('strong',name),plot(series.delay,name+' RTT',' ms',120,26));
		rows.append(row);
	}
	return rows;
}

async function gatewayHistoryPanel(content,api,signal) {
	const panel=node('section'), result=node('div'), feedback=node('p');
	feedback.setAttribute('role','status');
	panel.dataset.gatewayHistory='detail';
	panel.append(node('h2','Gateway quality history'));
	content.append(panel);
	try {
		const {reads}=await api.request('/api/v1/forms',{signal});
		if (signal.aborted) return;
		const descriptor=reads?.gatewayHistory;
		if (!descriptor) throw new Error('Gateway history is unavailable.');
		const form=node('form'), select=node('select'), button=node('button','View history');
		select.name='range'; select.id='gateway-history-range';
		for (const choice of descriptor.fields.range.choices) select.add(new Option(intervals[choice],choice));
		select.value=descriptor.fields.range.default;
		const label=node('label','History range'); label.htmlFor=select.id;
		button.type='submit'; const error=node('small','','error'); error.dataset.errorFor='range';
		const message=node('p','','error'); message.dataset.formError='';
		form.append(label,select,error,button,message);
		panel.append(form);
		panel.append(result,feedback);
		function render(data) {
			result.replaceChildren();
			const names=Object.keys(data.gateways);
			if (!names.length) { feedback.textContent='No gateway history in this window.'; return; }
			feedback.textContent='Intervals of '+data.step/60+' minutes ending '+new Date(data.t.at(-1)*1000).toLocaleString()+'.';
			const gateway=node('select'), title=node('label','Gateway history for'); gateway.id='gateway-history-name'; title.htmlFor=gateway.id;
			for (const name of names) gateway.add(new Option(name,name));
			const charts=node('div');
			function draw() {
				charts.replaceChildren();
				for (const [key,label,unit] of [['delay','Round-trip time',' ms'],['stddev','RTT deviation',' ms'],['loss','Packet loss','%']]) {
					const figure=node('figure'), values=data.gateways[gateway.value][key], latest=values.at(-1);
					figure.append(node('figcaption',label+' · '+(latest===null ? 'No latest measurement' : measure(latest,unit))),
						plot(values,gateway.value+' '+label,unit,280,48));
					charts.append(figure);
				}
			}
			gateway.addEventListener('change',draw);
			result.append(title,gateway,charts); draw();
		}
		let generation=0;
		async function load(range) {
			const request=++generation;
			const data=await api.request(descriptor.path,{query:new URLSearchParams({range}),signal});
			if (!signal.aborted && request===generation) render(data);
		}
		registerForm(form,{descriptor,signal,async execute(values) { await load(values.range); }});
		await load(select.value);

	} catch (failure) {
		if (!signal.aborted) { result.replaceChildren(); feedback.textContent=failure.message; panel.append(feedback); }
	}
}

