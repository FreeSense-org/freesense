/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {actionLink, asIconButton, style, choices, el, errorOutput, formActions, hint, labeled, panel} from '../shared/ui.js';
import {registerForm} from '../shared/commands.js';
import {routingLink} from './static-routing.js';
import {message as translated} from '../shared/language.js';

const page = '/system/routing/groups';

function formField(form, name, control, label) {
	control.name = name;
	control.setAttribute('aria-label',label);
	labeled(form,label,control);
	const error=el('small');
	error.id='gateway-group-error-'+name;
	control.setAttribute('aria-describedby',error.id);
	style(error, 'error');
	error.dataset.errorFor=name;
	error.setAttribute('aria-live','polite');
	control.parentElement.append(error);
	return control;
}

function memberChoices(state, record, table) {
	const selected = state.row?.members ?? [];
	const selectedById = new Map(selected.map(row=>[row.gateway,row]));
	// Keep the reviewed order of existing equal-tier members when editing the group.
	const ids = [...new Set([...selectedById.keys(), ...Object.keys(state.gateways)])];
	const controls = [];
	const rows = ids.map(id => {
		const gateway = state.gateways[id];
		const saved = selectedById.get(id);
		const tier = el('select');
		const label = gateway?.name ?? id;
		tier.setAttribute('aria-label',translated('Tier for ')+label);
		tier.add(new Option('Never',''));
		for (let index=1; index<=record.fields.tier.max; index++) tier.add(new Option('Tier '+index,index));
		tier.value=saved?.tier ?? '';

		const vip = el('select');
		vip.setAttribute('aria-label',translated('Virtual IP for ')+label);
		vip.add(new Option('Interface address',''));
		const ipv6 = gateway?.address.includes(':');
		for (const [key,candidate] of Object.entries(state.virtualIps)) {
			if (candidate.role === gateway?.role && candidate.address.includes(':')===ipv6) {
				vip.add(new Option(candidate.address, key));
			}
		}
		if (saved?.vip && ![...vip.options].some(option=>option.value===saved.vip)) {
			const missing=new Option('Unavailable virtual IP',saved.vip);
			missing.disabled=true; vip.add(missing);
		}
		vip.value = saved?.vip ?? '';
		controls.push({id,tier,vip,ipv6,enabled:gateway?.enabled===true});
		return [label, gateway?.role.toUpperCase() ?? 'Unavailable', gateway ? (ipv6 ? 'IPv6':'IPv4') : 'Unavailable',tier,vip];
	});
	function updateChoices() {
		const families = new Set(controls.filter(entry=>entry.tier.value).map(entry=>entry.ipv6));
		for (const entry of controls) {
			const conflicting = families.has(!entry.ipv6);
			for (const option of [...entry.tier.options].slice(1)) option.disabled = !entry.enabled || conflicting;
			entry.vip.disabled = !entry.tier.value || !entry.enabled;
		}
	}
	for (const {tier} of controls) tier.addEventListener('change',updateChoices);
	updateChoices();
	return {
		table: table(['Gateway','Interface','Family','Tier','Virtual IP'],rows),
		read: () => controls.flatMap(({id,tier,vip}) => tier.value === '' ? [] :
			[{gateway:id,tier:Number(tier.value),...(vip.value ? {vip:vip.value}:{})}]),
	};
}

function editor(content,state,registry,api,signal,navigate,permissions,table) {
	const row=state.row;
	const operation = row ? 'editGatewayGroup':'createGatewayGroup';
	const descriptor=registry.operations[operation];
	if (!descriptor) {
		if (row) content.append(table(['Setting','Value'],[
			['Group Name',row.name], ['Trigger Level',state.triggers[row.trigger]],
			['Keep Failover States',state.recovery[row.keep_failover_states ?? '']],
			['Description',row.description ?? ''],
			['Priority',row.members.map(member=>(state.gateways[member.gateway]?.name ?? member.gateway)+' (Tier '+member.tier+')').join(', ')],
		]));
		else content.append(el('p',translated('Open a saved group to review its members.')));
		return;
	}
	if (!state.linksAvailable || !Object.values(state.gateways).some(gateway=>gateway.enabled)) {
		content.append(el('p',translated('Configure an enabled gateway on an assigned static interface before editing groups.')));
		return;
	}
	const form=el('form');
	const identity=panel('Gateway Group',false,{icon:'routing'}), priority=panel('Gateway Priority',false,{icon:'table'}),
		behaviour=panel('Failover Behaviour',false,{icon:'sliders'});
	form.append(identity,priority,behaviour);
	const name=formField(identity,'name',el('input'),'Group Name');
	name.value=row?.name ?? ''; name.readOnly=Boolean(row);
	const member=memberChoices(state,descriptor.fields.members.items,table);
	const fieldset=el('fieldset');
	fieldset.dataset.computed='members';
	fieldset.append(member.table);
	const memberError=el('p');
	style(memberError, 'error');
	memberError.dataset.errorFor='members';
	memberError.setAttribute('role','alert');
	fieldset.append(memberError);
	priority.append(fieldset,hint(translated('A lower tier has higher priority. Keep all selected gateways in the same IP family.')));
	formField(behaviour,'keep_failover_states',
		choices(descriptor.fields.keep_failover_states,row?.keep_failover_states ?? '',state.recovery),'Keep Failover States');
	formField(behaviour,'trigger',choices(descriptor.fields.trigger,row?.trigger ?? 'down',state.triggers),'Trigger Level');
	formField(behaviour,'description',el('input'),'Description').value=row?.description ?? '';
	const save=el('button',translated('Save'));
	save.type='submit'; save.disabled=true;
	form.append(formActions(...(permissions.gatewayGroups ? [actionLink(translated('Cancel'),page,'close')] : []),save));
	content.append(form);
	const computed={revision:()=>state.revision,members:member.read};
	if (row) computed.id=()=>row.id;
	registerForm(form,{descriptor,signal,computed,async execute(body) {
		const saved=await api.request(descriptor.path,{method:descriptor.method,command:operation,body,signal});
		if (!signal.aborted) await navigate(permissions.gatewayGroups ? page : page+'/edit/'+saved.id,'Gateway group draft saved.');
	}});
}

function removeForm(row,state,descriptor,api,signal,navigate) {
	const form=el('form'), button=el('button',translated('Delete'));
	button.type='submit'; style(button, 'button.secondary'); button.disabled=true;
	button.setAttribute('aria-label',translated('Delete ')+row.name);
	asIconButton(button,'delete','danger');
	form.append(button,errorOutput());
	registerForm(form,{descriptor,signal,computed:{id:()=>row.id,revision:()=>state.revision},
		async execute(body) {
			await api.request(descriptor.path,{method:descriptor.method,command:'removeGatewayGroup',body,signal});
			if (!signal.aborted) await navigate(page,'Gateway group draft removed.');
		}});
	return form;
}

function approvalControls(content,state,operations,api,signal,navigate) {
	const approval = state.approval;
	if (!approval) {
		content.append(el('p',translated('Group approval is unavailable.')));
		return;
	}
	content.append(el('p', approval.pending ? 'Saved gateway group changes are awaiting approval.' : 'Saved and approved group configurations match.'));
	const actions = el('div');
	style(actions, 'actions');
	for (const [active,operation,title,revision,notice] of [
		[approval.pending,'approveGatewayGroups','Approve saved groups',state.revision,'Gateway group configuration approved.'],
		[approval.can_rollback,'rollbackGatewayGroups','Roll back approval',approval.revision,'Previous group approval restored.'],
	]) {
		const descriptor=operations[operation];
		if (!active || !descriptor) continue;
		const form=el('form'), button=el('button',title);
		button.type='submit'; button.disabled=true;
		form.append(button,errorOutput());
		actions.append(form);
		const computed={revision:()=>revision};
		if (operation==='approveGatewayGroups') computed.approvalRevision=()=>approval.revision;
		registerForm(form,{descriptor,signal,computed,async execute(body) {
			await api.request(descriptor.path,{method:descriptor.method,command:operation,body,signal});
			if (!signal.aborted) await navigate(page,notice);
		}});
	}
	if (actions.childElementCount) content.append(actions);
}

export async function gatewayGroupsPage(content,api,signal,permissions,table,navigate) {
	const suffix=location.pathname.slice(page.length);
	const [state,registry]=await Promise.all([
		api.request('/api/v1/routing/groups'+suffix,{signal}),
		api.request('/api/v1/forms',{signal}),
	]);
	if (signal.aborted) return;
	content.append(el('p',translated('Group approval records the reviewed configuration. Live forwarding integration is pending.')));
	if (suffix) {
		editor(content,state,registry,api,signal,navigate,permissions,table);
		return;
	}
	approvalControls(content,state,registry.operations,api,signal,navigate);
	if (registry.operations.createGatewayGroup) content.append(routingLink('Add gateway group',page+'/edit'));
	if (!state.groups.length) {
		content.append(el('p',translated('No gateway groups are configured.')));
		return;
	}
	const remove=registry.operations.removeGatewayGroup;
	const actions=permissions.gatewayGroupEditor || remove;
	const rows=state.groups.map(row=>{
		const cells=[row.name,row.members.map(member=>(state.names[member.gateway]??member.gateway)+' (Tier '+member.tier+')').join(', '),
			state.triggers[row.trigger],row.description ?? ''];
		if (actions) {
			const box=el('div'); style(box, 'rowActions');
			if (permissions.gatewayGroupEditor) {
				const link=routingLink(registry.operations.editGatewayGroup?'Edit':'View',page+'/edit/'+row.id);
				link.setAttribute('aria-label',link.textContent+' '+row.name);
				asIconButton(link,registry.operations.editGatewayGroup?'edit':'info');
				box.append(link);
			}
			if (remove) box.append(removeForm(row,state,remove,api,signal,navigate));
			cells.push(box);
		}
		return cells;
	});
	content.append(table(['Group Name','Priority','Trigger Level','Description',...(actions?['Actions']:[])],rows));
}
