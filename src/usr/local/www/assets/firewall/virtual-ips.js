/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {addLink, asIconButton, el, style} from '../shared/ui.js';
import {message, serverMessage} from '../shared/language.js';
import {registerForm} from '../shared/commands.js';
import {listToolbar, settingsForm} from '../shared/settings-form.js';
import {missingPrograms, table} from '../shared/page-parts.js';

const page='/firewall/virtual-ips';
const endpoint='/api/v1'+page;

// The pinned types. IP Alias: an address on the interface or on a CARP address; CARP: shared with the other node of a cluster;
// Proxy ARP: answered through choparp; Other: routed to the firewall, not configured on any interface.
const modes={ipalias:'IP Alias',carp:'CARP',proxyarp:'Proxy ARP',other:'Other'};
const typeHelp='IP Alias adds an address with its mask to an interface, a CARP address or localhost. CARP is an address two firewalls share: '
	+'both need the same VHID group and password; the lowest advertising base and skew is the master. Proxy ARP answers ARP for an IPv4 address '
	+'or network (enter a CIDR block) without adding it to the interface. Other is an address or network routed to the firewall, used in '
	+'NAT and rules but not configured on any interface. Expansion: disable expansion of this entry into IPs on NAT lists (e.g. 192.168.1.0/24 expands to 256 entries).';
const shown=row=>row.subnet_bits&&row.type!=='single'?row.address+'/'+row.subnet_bits:row.address;

// Rows by type, as the pinned page script: CARP settings for CARP; Address type and Expansion for Proxy ARP and Other, whose
// prefix applies to a network only.
function typeFields(form) {
	if (!form) return;
	const field=name=>form.querySelector('[name="'+name+'"], [data-computed="'+name+'"]');
	const row=name=>field(name)?.closest('[data-field]');
	const sync=()=>{
		const mode=field('mode')?.value??'ipalias', network=field('type')?.value==='network';
		const own=mode==='ipalias'||mode==='carp';
		for (const name of ['type','noexpand']) { const item=row(name); if (item) item.hidden=own; }
		for (const name of ['password','password_confirm','vhid','advbase','advskew']) { const item=row(name); if (item) item.hidden=mode!=='carp'; }
		const bits=row('subnet_bits'); if (bits) bits.hidden=!own&&!network;
	};
	form.addEventListener('change',sync);
	sync();
}

function link(title,path) {
	const item=el('a',message(title)); item.href=path; item.dataset.page=''; return item;
}

function removeButton(row,revision,descriptor,api,signal,navigate) {
	const form=el('form'), button=el('button',message('Delete'));
	button.type='submit'; button.disabled=true; button.setAttribute('aria-label',message('Delete')+' '+row.address);
	asIconButton(button,'delete','danger');
	const error=el('p'); error.dataset.formError=''; error.setAttribute('role','alert');
	form.append(button,error);
	registerForm(form,{descriptor,signal,computed:{revision:()=>revision,id:()=>row.id},
		confirmation:()=>message('Remove the saved IP alias {address}?',{address:row.address}),
		async execute(body) {
			await api.request(descriptor.path,{method:descriptor.method,command:'removeVirtualIp',body,signal});
			if (!signal.aborted) await navigate(page,message('Virtual IP removed from the draft. Apply changes to update the interface.'));
		}});
	return form;
}

async function virtualIpsPage(content,api,signal,listing,permissions,table,navigate) {
	const suffix=location.pathname.slice((page+'/edit').length);
	const [state,registry]=await Promise.all([api.request(listing?endpoint:endpoint+'/edit'+suffix,{signal}),api.request('/api/v1/forms',{signal})]);
	if (signal.aborted) return;
	const ops=registry.operations;
	if (!listing) {
		if (permissions.virtualIps) content.append(link('Back to Virtual IPs',page));
		const row=state.row, operation=row?'editVirtualIp':'createVirtualIp';
		if (ops[operation]) {
			const values={role:'lan',mode:'ipalias',type:'single',...state.defaults,...row,noexpand:row?.noexpand==='yes',revision:state.revision};
			settingsForm(content,{operation,descriptor:ops[operation],values,
				title:message('Edit Virtual IP'),submit:message('Save virtual IP'),api,signal,
				alwaysSubmit:['mode','type','subnet_bits','noexpand','password','password_confirm','vhid','advbase','advskew'],
				sections:[{title:message('Edit Virtual IP'),icon:'virtual-ip',fields:['mode','role','type','address','subnet_bits','noexpand','password',
					'password_confirm','vhid','advbase','advskew','description'],help:message(typeHelp)}],
				saved:receipt=>navigate(permissions.virtualIps?page:page+'/edit/'+receipt.id,message('Virtual IP saved. Apply changes to update the interface.'))});
			const id=content.querySelector('input[name=id]'); if (id) { id.type='hidden'; id.closest('[data-field]').hidden=true; }
			typeFields(content.querySelector('form'));
		} else if (row) {
			content.append(table(['Virtual IP address','Interface','Type','Description'].map(text=>message(text)),[[shown(row),row.role.toUpperCase(),message(modes[row.mode??'ipalias']),row.description??'']]));
		} else content.append(el('p',message('Open an existing IP alias using its edit link.')));
		return;
	}
	content.append(...missingPrograms(state.missingPrograms));
	if (ops.createVirtualIp) content.append(listToolbar(addLink(message('Add virtual IP'),page+'/edit')));
	const active=state.confirmed?.addresses ?? [];

	const actions=permissions.virtualIpEditor || ops.removeVirtualIp;
	const rows=state.addresses.map(row=>{
		const own=(row.mode??'ipalias')==='ipalias'||(row.mode??'ipalias')==='carp';
		const where=state.interfaces?.[row.role]??row.role.toUpperCase();
		const cells=[shown(row),where,message(modes[row.mode??'ipalias'])+((row.mode??'ipalias')==='carp'?' (VHID '+row.vhid+', '+row.advbase+'/'+row.advskew+')':''),row.description??'',
			message(!own?'Not on the interface':!state.confirmed?'Unavailable':state.confirmed.addresses.some(link=>link.address===row.address)?'Confirmed':'Saved')];
		if (actions) {
			const box=el('div'); style(box, 'actions');
			if (permissions.virtualIpEditor) {
				const edit=link(ops.editVirtualIp?'Edit':'View',page+'/edit/'+row.id); edit.setAttribute('aria-label',edit.textContent+' '+row.address); box.append(edit);
			}
			if (ops.removeVirtualIp) box.append(removeButton(row,state.revision,ops.removeVirtualIp,api,signal,navigate));
			cells.push(box);
		}
		return cells;
	});
	if (rows.length) content.append(table(['Virtual IP address','Interface','Type','Description','Last confirmed',...(actions?['Actions']:[])].map(text=>message(text)),rows));
	else content.append(el('p',message('No virtual IPs are saved.')));
	const retired=active.filter(link=>!state.addresses.some(row=>row.address===link.address));
	if (retired.length) content.append(el('h2',message('Confirmed addresses pending removal')),
		table(['Virtual IP address','Interface'].map(text=>message(text)),retired.map(link=>[link.address,link.role.toUpperCase()])));
	if (!state.confirmed) content.append(el('p',message('The last confirmed configuration is unavailable.')));
	for (const [operation,title,revision] of [['applyVirtualIps','Apply changes',state.revision],
		['rollbackVirtualIps','Roll back',state.confirmed?.can_rollback?state.confirmed.active:null]]) {
		if (ops[operation] && revision) settingsForm(content,{operation,descriptor:ops[operation],values:{revision},title:message(title),submit:message(title),api,signal,
			// The receipt says what happened (CARP pass, a device that failed, missing proxy ARP); show it.
			saved:receipt=>navigate(page,(receipt.notices??[operation==='applyVirtualIps'?'Virtual IP changes applied.':'Previous virtual IP configuration restored.'])
				.map(serverMessage).join(' '))});
	}
}

export async function render(ctx) {
	const listing = ctx.subPath === '';
	if (!listing) ctx.setTitle(message('Edit virtual IP'));
	await virtualIpsPage(ctx.target, ctx.api, ctx.signal, listing, ctx.permissions, table, ctx.navigate);
}
