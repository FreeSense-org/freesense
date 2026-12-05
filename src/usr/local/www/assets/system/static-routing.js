/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {asIconButton, badge, button, emptyState, iconButton, modal, style, el, formCancel, labeled} from '../shared/ui.js';
import {registerForm} from '../shared/commands.js';
import {settingsForm} from '../shared/settings-form.js';
import {message} from '../shared/language.js';

// Pinned defaults of the monitor (mirrored from GatewayMonitorSettings::DEFAULTS; a PHP test keeps them equal).
const monitorDefaults = {latencylow: 200, latencyhigh: 500, losslow: 10, losshigh: 20,
	interval: 500, loss_interval: 2000, time_period: 60000, alert_interval: 1000, data_payload: 1};
const monitorLabels = {latencylow: 'Latency from', latencyhigh: 'Latency to', losslow: 'Loss from', losshigh: 'Loss to', interval: 'Probe interval',
	loss_interval: 'Loss interval', time_period: 'Time period', alert_interval: 'Alert interval', data_payload: 'Data payload'};
const killModes = {'': 'Default (use global behavior)', none: 'Do not kill states', down: 'Kill states for this gateway'};
const flagFields = ['monitor_disabled', 'action_disable', 'force_down', 'dpinger_dont_add_static_route'];
const optionalFields = ['description', 'weight', 'ipprotocol', 'monitor', 'gw_down_kill_states', 'nonlocal', ...flagFields, ...Object.keys(monitorDefaults)];

// The pinned editor in panels: Gateway and Monitoring open, the rarely changed thresholds and probe timing closed.
const gatewaySections = () => [
	{title: 'Gateway', fields: ['id', 'enabled', 'role', 'ipprotocol', 'name', 'address', 'nonlocal', 'weight', 'description']},
	{title: 'Monitoring', disclosure: true, open: true, fields: [
		'monitor', 'monitor_disabled', 'action_disable', 'force_down', 'dpinger_dont_add_static_route', 'gw_down_kill_states']},
	{title: 'Thresholds', disclosure: true, fields: ['latencylow', 'latencyhigh', 'losslow', 'losshigh'],
		help: message('Latency in milliseconds and packet loss in percent. Defaults: latency {latency}, loss {loss}.', {latency: '200/500', loss: '10/20'})},
	{title: 'Probe timing', disclosure: true, fields: ['interval', 'loss_interval', 'time_period', 'alert_interval', 'data_payload'],
		help: message('A longer time period smooths the results but delays alerts; the intervals are in milliseconds.')},
];

const gatewayHelp = {
	ipprotocol: 'Choose the Internet Protocol this gateway uses.',
	nonlocal: 'Allows a gateway outside the interface subnet, as hosting and cloud providers with a /32 or /31 address need. A direct host route to the gateway is added.',
	weight: 'Weight of this gateway when it is used in a gateway group (1 to 30).',
	monitor: 'Alternative address probed instead of the gateway. Leave empty to probe the gateway itself.',
	monitor_disabled: 'Considers this gateway always up and starts no probe.',
	action_disable: 'No action is taken on gateway events. The gateway is always considered up.',
	force_down: 'Forces this gateway to be considered down.',
	dpinger_dont_add_static_route: 'By default a host route sends the monitor IP through this gateway; this option leaves routing alone.',
	gw_down_kill_states: 'State killing when this gateway goes down; the empty choice follows the global setting.',
	latencylow: 'Low threshold for latency in milliseconds (default 200).', latencyhigh: 'High threshold for latency in milliseconds (default 500).',
	losslow: 'Low threshold for packet loss in percent (default 10).', losshigh: 'High threshold for packet loss in percent (default 20).',
	interval: 'How often an ICMP probe is sent, in milliseconds (default 500).',
	loss_interval: 'Time before a probe is treated as lost, in milliseconds (default 2000).',
	time_period: 'Time over which results are averaged, in milliseconds (default 60000).',
	alert_interval: 'Time between checks for an alert condition, in milliseconds (default 1000).',
	data_payload: 'Bytes of data in each ICMP probe (default 1).',
};

const base = '/system/routing/';
const areas = {
	gateways: {title:'Gateways', singular:'gateway', editor:'gatewayEditor', list:'gateways',
		create:'createGateway', edit:'editGateway', remove:'removeGateway', apply:'applyGateways', rollback:'rollbackGateways'},
	groups: {title:'Gateway Groups', editor:'gatewayGroupEditor', list:'gatewayGroups'},
	routes: {title:'Static Routes', singular:'static route', editor:'staticRouteEditor', list:'staticRoutes',
		create:'createStaticRoute', edit:'editStaticRoute', remove:'removeStaticRoute', apply:'applyStaticRoutes', rollback:'rollbackStaticRoutes'},
};

export function routingLink(label, path) {
	const item = el('a',label);
	item.href = path;
	item.dataset.page = '';
	return item;
}

function removeButton(label, id, revision, operation, descriptor, api, signal, saved) {
	const form = el('form'), button = el('button',message('Delete')), error = el('p');
	button.type = 'submit';
	button.disabled = true;
	button.setAttribute('aria-label',message('Delete ') + label);
	asIconButton(button,'delete','danger');
	error.setAttribute('role','alert');
	error.dataset.formError = '';
	form.append(button,error);
	registerForm(form,{descriptor,signal,computed:{id:()=>id,revision:()=>revision},
		confirmation:()=> 'Remove ' + label + ' from the saved routing settings?',
		async execute(body) {
			await api.request(descriptor.path,{method:descriptor.method,command:operation,body,signal});
			if (!signal.aborted) await saved();
		}});
	return form;
}

function editor(content, gateway, state, group, page, ops, api, signal, permissions, navigate, table) {
	const row = state.row;
	const operation = row ? group.edit : group.create;
	if (!ops[operation]) {
		if (row) {
			const fields = gateway ? [['Name',row.name],['Interface',row.role],['Gateway',row.address],['Monitor IP',row.monitor ?? row.address],
				['Gateway monitoring',row.monitor_disabled?'Disabled':'Enabled'],['Weight', row.weight ?? 1],
				...Object.entries(monitorDefaults).map(([key, value]) => [monitorLabels[key], row[key] ?? value])] :
				[['Destination network',row.destination],['Gateway',state.choices[row.gateway] ?? row.gateway]];
			content.append(table(['Setting','Value'],[...fields,['Enabled',row.enabled?'Yes':'No'],['Description',row.description ?? '']]));
		} else content.append(el('p',message('Open a saved entry using its edit link.')));
		return;
	}
	const key = gateway ? 'role' : 'gateway';
	const labels = Object.fromEntries(Object.entries(state.choices).map(([id,label]) => [id, gateway ? id.toUpperCase() + ' (' + label + ')' : label]));
	if (row && !Object.hasOwn(labels,row[key])) labels[row[key]] = row[key] + ' (unavailable)';
	const options = Object.keys(labels);
	if (!options.length) {
		content.append(el('p',gateway?'Configure a static interface address before adding a gateway.':'Configure a gateway before adding a static route.'));
		return;
	}
	const descriptor = ops[operation];
	const fields = {...descriptor.fields,[key]:{type:'enum',required:true,label:descriptor.fields[key].label,choices:options}};
	const choiceLabels = {[key]:labels};
	if (gateway) {
		for (const [name, text] of Object.entries(gatewayHelp)) if (fields[name]) fields[name] = {...fields[name], help: message(text)};
		choiceLabels.ipprotocol = {inet: 'IPv4', inet6: 'IPv6'};
		choiceLabels.gw_down_kill_states = Object.fromEntries(Object.entries(killModes).map(([value, text]) => [value, message(text)]));
	}
	const values = {[key]:options[0],enabled:true,description:'',...(gateway ? {weight:1,nonlocal:false,ipprotocol:row?.address?.includes(':') ? 'inet6' : 'inet',monitor:'',gw_down_kill_states:'',
		...Object.fromEntries(flagFields.map(name => [name, false])),...monitorDefaults} : {}),...row,revision:state.revision};
	const fieldEditors = {byName:{enabled(enabled) {
		const holder = el('div'), input = el('input');
		input.type = 'checkbox'; input.checked = !enabled; input.dataset.computed = 'enabled';
		labeled(holder,message('Disabled'),input);
		return {group:holder.firstElementChild,read:()=>!input.checked};
	}}};
	settingsForm(content,{operation,descriptor:{...descriptor,fields,choiceLabels},values,
		title:gateway?'Edit Gateway':'Edit Route Entry',submit:'Save',api,signal,fieldEditors,alwaysSubmit:gateway ? optionalFields : ['description'],
		...(gateway ? {sections:gatewaySections(),accordion:'system-gateway-edit'} : {}),
		saved:receipt=>navigate(permissions[group.list]?page:page+'/edit/'+receipt.id,'Settings saved. Apply changes on the ' + group.title + ' page.')});
	const id = content.querySelector('input[name="id"]');
	if (id) { id.type = 'hidden'; id.closest('[data-field]').hidden = true; }
}

// D1: the monitor settings of a built-in gateway (the static WAN one, WAN_DHCP6, WAN_6RD, ...) in a modal, as the pinned editor allowed for
// these gateways: name, interface and address come from the interface; monitoring, thresholds, timing and description are editable.
function openDynamic(content, row, state, descriptor, api, signal, navigate, page) {
	const editor = modal({host: content, signal, className: 'is-wide'});
	const dialog = editor.dialog;
	content.append(dialog);
	const fields = {...descriptor.fields};
	for (const [name, text] of Object.entries(gatewayHelp)) if (fields[name]) fields[name] = {...fields[name], help: message(text)};
	const choiceLabels = {gw_down_kill_states: Object.fromEntries(Object.entries(killModes).map(([value, text]) => [value, message(text)]))};
	const values = {monitor: '', gw_down_kill_states: '', description: '', ...Object.fromEntries(flagFields.map(name => [name, false])), ...monitorDefaults,
		...Object.fromEntries(Object.entries(row).filter(([key]) => Object.hasOwn(fields, key))), name: row.name, revision: state.revision};
	settingsForm(dialog, {operation: 'saveDynamicGateway', descriptor: {...descriptor, fields, choiceLabels}, values,
		title: message('Edit Gateway') + ' ' + row.name, submit: 'Save', api, signal,
		alwaysSubmit: ['description', 'monitor', 'gw_down_kill_states', ...flagFields, ...Object.keys(monitorDefaults)],
		sections: [{title: 'Gateway', fields: ['name', 'description']}, ...gatewaySections().slice(1)], accordion: 'system-gateway-dynamic',
		saved: async receipt => { editor.close(); await navigate(page, receipt.message ?? 'Settings saved.'); }});
	const name = dialog.querySelector('input[name="name"]');
	if (name) { name.readOnly = true; name.closest('[data-field]')?.append(el('p', row.role.toUpperCase() + ' · ' + row.address)); }
	const heading = dialog.querySelector('h2');
	if (heading) { heading.id = 'dynamic-gateway-' + row.id; editor.labelBy(heading); }
	formCancel(dialog.querySelector('form'), () => editor.close());
	editor.open();
}

export async function staticRoutingPage(content, api, signal, gateway, listing, permissions, table, navigate) {
	const area = gateway ? 'gateways' : 'routes';
	const group = areas[area], page = base + area;
	const suffix = listing ? '' : location.pathname.slice(page.length);
	const [state, registry] = await Promise.all([api.request('/api/v1/routing/' + area + suffix,{signal}),api.request('/api/v1/forms',{signal})]);
	if (signal.aborted) return;
	const ops = registry.operations;
	if (!listing) {
		editor(content,gateway,state,group,page,ops,api,signal,permissions,navigate,table);
		return;
	}
	if (state.confirmed?.pending) content.append(el('p',gateway?'Gateway changes are waiting to be applied.':'Static route changes are waiting to be applied.'));
	if (ops[group.create]) content.append(routingLink('Add ' + group.singular,page + '/edit'));
	const actions = permissions[group.editor] || ops[group.remove];
	const chosen = Object.values(state.defaultSelection ?? {});
	const rows = [...(state.defaults ?? []), ...state.rows].map(row => {
		const builtin = row.id === 'wan4' || row.id === 'wan6' || row.dynamic === true;
		const label = gateway ? row.name : row.destination;
		const isDefault = row.dynamic ? chosen.includes(row.name) || (row.id === 'wan6' && !state.defaultSelection?.defaultgw6)
			|| (row.id === 'wan4' && !state.defaultSelection?.defaultgw4) : row.id === 'wan4' || row.id === 'wan6';
		const cells = gateway ? [label,builtin?(isDefault?(row.address.includes(':')?'IPv6':'IPv4'):''):(
			chosen.includes(row.name)?(row.address.includes(':')?'IPv6':'IPv4'):''),row.role.toUpperCase(),row.address,row.monitor ?? row.address,
			row.description ?? ''] :
			[label,row.gatewayLabel,row.role?.toUpperCase() ?? 'Unavailable',row.description ?? ''];
		cells.push(builtin?badge(row.dynamic?'From interface settings':'From WAN settings','info'):badge(row.enabled?'Enabled':'Disabled',row.enabled?'pass':'neutral'));
		if (actions || (builtin && ops.saveDynamicGateway)) {
			const box = el('div'); style(box, 'rowActions');
			if (builtin && gateway && ops.saveDynamicGateway) {
				box.append(iconButton('edit', 'Edit ' + label, () => openDynamic(content, row, state, ops.saveDynamicGateway, api, signal, navigate, page)));
			}
			if (!builtin && permissions[group.editor]) {
				const edit = routingLink(ops[group.edit]?'Edit':'View',page+'/edit/'+row.id);
				edit.setAttribute('aria-label',edit.textContent+' '+label);
				asIconButton(edit,ops[group.edit]?'edit':'info');
				box.append(edit);
			}
			if (!builtin && ops[group.remove]) box.append(removeButton(label,row.id,state.revision,group.remove,ops[group.remove],
				api,signal,()=>navigate(page,'Entry removed from the draft. Apply changes to update the routing table.')));
			cells.push(box);
		}
		return cells;
	});
	const headers = gateway ? ['Name','Default','Interface','Gateway','Monitor IP','Description'] : ['Destination','Gateway','Interface','Description'];
	if (rows.length) content.append(table([...headers,'Status',...(actions?['Actions']:[])],rows));
	else content.append(emptyState(gateway?'No gateways are configured.':'No static routes are configured.'));
	if (!state.confirmed) content.append(el('p',message('The last confirmed configuration is unavailable.')));
	if (gateway && ops.saveDefaultGateways && state.defaultChoices) {
		const spec = ops.saveDefaultGateways;
		const names = family => ['', ...state.defaultChoices[family]];
		const fields = {revision: spec.fields.revision,
			defaultgw4: {...spec.fields.defaultgw4, type: 'enum', choices: names(4),
				help: message('Choose a gateway or failover group as the default gateway. The default route follows it once saved.')},
			defaultgw6: {...spec.fields.defaultgw6, type: 'enum', choices: names(6)}};
		const automatic = {'': message('Automatic')};
		settingsForm(content,{operation:'saveDefaultGateways',descriptor:{
			...spec,fields,choiceLabels:{defaultgw4:{...automatic,...Object.fromEntries(names(4).slice(1).map(n => [n, n]))},
			defaultgw6:{...automatic,...Object.fromEntries(names(6).slice(1).map(n => [n, n]))}}},
			values:{...state.defaultSelection,revision:state.revision},title:message('Default gateway'),submit:'Save',api,signal,alwaysSubmit:['defaultgw4','defaultgw6'],
			saved:()=>navigate(page,'Default gateway saved.')});
	}
	for (const [operation, title, revision] of [[group.apply,'Apply changes',state.revision],
		[group.rollback,'Roll back',state.confirmed?.can_rollback ? state.confirmed.active : null]]) {
		if (!ops[operation] || !revision) continue;
		settingsForm(content,{operation,descriptor:ops[operation],values:{revision},title,submit:title,api,signal,
			saved:()=>navigate(page,operation===group.apply?'Routing changes applied.':'Previous routing settings restored.')});
	}
}
