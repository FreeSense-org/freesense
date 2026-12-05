/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {registerForm, runRegisteredForm} from '../shared/commands.js';
import {actionLink, badge, emptyState, pageActions, statTile, toolbar, toolbarFill} from '../shared/ui.js';
import {areaChart} from '../shared/live-chart.js';
import {icon} from '../shared/icons.js';
import {diagnosticPage, node} from '../shared/diagnostic-filters.js';
import {message as translated, formatDateTime} from '../shared/language.js';
import {notify} from '../shared/notify.js';
import {rowCommand} from '../shared/settings-form.js';

// The "Kill states" action of a gateway (Status > Gateways, Gateway Groups): the states that route through its address.
function killStatesButton(address, {registry, api, signal, reload}) {
	const descriptor = registry.operations?.killGatewayStates;
	if (!descriptor || !address || address === 'dynamic') return null;
	return rowCommand({icon: 'stop', label: translated('Kill states of gateway {address}', {address}), command: 'killGatewayStates', descriptor,
		values: {gateway: address}, api, signal, danger: true, confirmation: translated('End the states that use gateway {address}? Open connections through it are interrupted.', {address}),
		done: receipt => { notify(receipt.message); reload?.(); }});
}

const label = state => state[0].toUpperCase() + state.slice(1);
const measure = (value,unit) => value === null ? '—' : Number(value.toFixed(2)) + unit;

function rowCells(row, kill) {
	const name=node('div',row.name);
	if (row.default) name.append(node('div','Default IPv'+row.family,'quiet'));
	const iface=node('div',row.role.toUpperCase());
	if (row.device) iface.append(node('div',row.device,'quiet'));
	const state=node('div');
	state.append(badge(label(row.state),{online:'pass',degraded:'warn',down:'block'}[row.state] ?? 'neutral'));
	if (row.reason && row.reason.toLowerCase() !== row.state) state.append(node('div',row.reason,'quiet'));
	const cells=[name,iface,row.gateway,row.state==='disabled' ? '—' : row.monitor,
		measure(row.latency_ms,' ms'),measure(row.deviation_ms,' ms'),measure(row.loss_percent,'%'),state,row.description];
	if (kill) cells.push(killStatesButton(row.gateway,kill) ?? '');
	return cells;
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
	const registry = await api.request('/api/v1/forms',{signal});
	if (signal.aborted) return;
	const {reads} = registry;
	const path = reads.gatewayGroupStatus.path;
	const kill = {registry,api,signal};
	const hasKill = Boolean(registry.operations?.killGatewayStates);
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
					const time = node('time',formatDateTime(gateway.sampled_at));
					time.dateTime = new Date(gateway.sampled_at*1000).toISOString();
					time.title = translated('Last gateway observation'); state.append(time);
				}
				const cells = ['Tier '+member.tier+(member.selected ? ' · Selected' : ''),name,gateway.address,
					gateway.role.toUpperCase()+' ('+gateway.device+')',gateway.source ?? '—',state];
				if (hasKill) cells.push(killStatesButton(gateway.address,kill) ?? '');
				return cells;
			});
			panel.append(table(['Tier','Gateway','Address','Interface','Source','Status',...(hasKill ? ['Actions'] : [])],rows));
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
		pageActions(signal, actionLink(translated('Configure gateways'),'/system/routing/gateways'+(permissions.gateways ? '' : '/edit'),'settings'));
	}
	const options={key:'gatewayStatus',page:'/status/gateways',legend:'Filter gateways',loading:'Reading gateway observations…',
		followInterval:15000,labels:{state:'Monitor state',filter:'Search gateways'}};
	await diagnosticPage(content,api,signal,options,(result,devices,summary,results,progress,query,registry,reload) => {
		const kill=registry.operations?.killGatewayStates ? {registry,api,signal,reload} : null;
		const counts=Object.entries(result.counts).filter(([state,count]) => ['online','degraded','down'].includes(state) || count);
		// The same stat tiles as the dashboard widget: icon tile, value, label.
		const tiles=node('div',undefined,'fs-kpis');
		for (const [state,count] of counts) {
			tiles.append(statTile(label(state),String(count),{tone:{online:'pass',degraded:'warn',down:'block'}[state] ?? 'neutral',
				icon:icon({online:'check',degraded:'warning',down:'error'}[state] ?? 'stop')}));
		}
		summary.replaceChildren(tiles);
		results.replaceChildren();
		if (result.gateways.length) results.append(table(['Name','Interface','Gateway','Monitor','Round-trip time',
			'RTT deviation','Packet loss','Status','Description',...(kill ? ['Actions'] : [])],result.gateways.map(row => rowCells(row,kill))));
		else results.append(emptyState(result.total ? 'No gateways match these filters.' : 'No gateways are configured.'));
		progress.textContent=result.sampled_at===null ? translated('No observation has been recorded.') : translated('Last observation: {time}',{time:formatDateTime(result.sampled_at)});
	});
	if (!signal.aborted) await gatewayHistoryPanel(content,api,signal);
}

const intervals = {'10m':'10 minutes','1h':'1 hour','24h':'24 hours','7d':'7 days','30d':'30 days'};

// The dashboard widget: one compact chart per gateway, label left, current value right, the area under it.
export function gatewaySparklines(data, signal) {
	const rows=node('div',undefined,'fs-gw-charts');
	const entries=Object.entries(data.gateways);
	if (!entries.length) rows.append(node('p','No gateway history in this window.'));
	for (const [name,series] of entries) rows.append(areaChart({title:name,unit:' ms',times:data.t,values:series.delay,compact:true,signal}).element);
	return rows;
}

async function gatewayHistoryPanel(content,api,signal) {
	const panel=node('section'), result=node('div'), feedback=node('p',undefined,'form-text');
	feedback.setAttribute('role','status');
	panel.dataset.gatewayHistory='detail';
	panel.append(node('h2','Gateway quality history'));
	content.append(panel);
	try {
		const {reads}=await api.request('/api/v1/forms',{signal});
		if (signal.aborted) return;
		const descriptor=reads?.gatewayHistory;
		if (!descriptor) throw new Error('Gateway history is unavailable.');
		// Range and gateway in one toolbar row; a change applies at once.
		const form=node('form'), select=node('select'), gateway=node('select');
		select.name='range'; select.id='gateway-history-range';
		for (const choice of descriptor.fields.range.choices) select.add(new Option(translated(intervals[choice]),choice));
		select.value=descriptor.fields.range.default;
		const label=node('label','History range','visually-hidden'); label.htmlFor=select.id;
		gateway.id='gateway-history-name';
		const gatewayLabel=node('label','Gateway history for','visually-hidden'); gatewayLabel.htmlFor=gateway.id;
		const error=node('small','','error'); error.dataset.errorFor='range';
		const message=node('p','','error'); message.dataset.formError='';
		const submit=node('button','View history'); submit.type='submit'; submit.hidden=true;
		const bar=toolbar(label,select,gatewayLabel,gateway,toolbarFill());
		form.append(bar,error,submit,message);
		panel.append(form,result,feedback);
		const charts=node('div',undefined,'fs-gw-grid');
		result.append(charts);
		let data=null;
		function draw() {
			charts.replaceChildren();
			if (!data || !gateway.value) return;
			for (const [key,title,unit] of [['delay','Round-trip time',' ms'],['stddev','RTT deviation',' ms'],['loss','Packet loss','%']]) {
				const series=data.gateways[gateway.value][key];
				charts.append(areaChart({title: translated(title),unit,times:data.t,values:series,height:150,signal,
					colorVar:{delay:'--fs-series-1',stddev:'--fs-series-2',loss:'--fs-series-5'}[key]}).element);
			}
		}
		function render(next) {
			data=next;
			const names=Object.keys(data.gateways);
			const keep=gateway.value;
			gateway.replaceChildren(...names.map(name=>new Option(name,name)));
			if (names.includes(keep)) gateway.value=keep;
			if (!names.length) { feedback.textContent=translated('No gateway history in this window.'); draw(); return; }
			const minutes=data.step/60;
			feedback.textContent=translated(minutes===1 ? 'One value per minute, up to {time}.' : 'One value per {minutes} minutes, up to {time}.',{minutes,time:formatDateTime(data.t.at(-1),{dateStyle:'medium',timeStyle:'short'})});
			draw();
		}
		let generation=0;
		async function load(range) {
			const request=++generation;
			const next=await api.request(descriptor.path,{query:new URLSearchParams({range}),signal});
			if (!signal.aborted && request===generation) render(next);
		}
		registerForm(form,{descriptor,signal,async execute(values) { await load(values.range); }});
		gateway.addEventListener('change',draw);
		select.addEventListener('change',() => { runRegisteredForm(form); });
		await load(select.value);
	} catch (failure) {
		if (!signal.aborted) { result.replaceChildren(); feedback.textContent=failure.message; panel.append(feedback); }
	}
}
