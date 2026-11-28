/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {asIconButton, el, style} from '../shared/ui.js';
import {registerForm} from '../shared/commands.js';
import {settingsForm} from '../shared/settings-form.js';
import {missingPrograms, table} from '../shared/page-parts.js';

const page='/firewall/virtual-ips';
const endpoint='/api/v1'+page;

// The pinned types (CARP has its own capability). IP Alias: an address on the interface; Proxy ARP: answered through choparp;
// Other: routed to the firewall, not configured on any interface.
const modes={ipalias:'IP Alias',proxyarp:'Proxy ARP',other:'Other'};
const typeHelp='IP Alias adds a single free host address on the static LAN or WAN subnet. Proxy ARP answers ARP for an IPv4 address '
	+'or network (enter a CIDR block) without adding it to the interface. Other is an address or network routed to the firewall, used in '
	+'NAT and rules but not configured on any interface. Expansion: disable expansion of this entry into IPs on NAT lists (e.g. 192.168.1.0/24 expands to 256 entries).';
const shown=row=>row.type==='network'?row.address+'/'+row.subnet_bits:row.address;

// Show the Address type, prefix and Expansion rows only for Proxy ARP and Other, and the prefix only for a network (1.2 page script).
function typeFields(form) {
	if (!form) return;
	const field=name=>form.querySelector('[name="'+name+'"], [data-computed="'+name+'"]');
	const row=name=>field(name)?.closest('[data-field]');
	const sync=()=>{
		const mode=field('mode')?.value??'ipalias', network=field('type')?.value==='network';
		for (const name of ['type','noexpand']) { const item=row(name); if (item) item.hidden=mode==='ipalias'; }
		const bits=row('subnet_bits'); if (bits) bits.hidden=mode==='ipalias'||!network;
	};
	form.addEventListener('change',sync);
	sync();
}

function link(title,path) {
	const item=el('a',title); item.href=path; item.dataset.page=''; return item;
}

function removeButton(row,revision,descriptor,api,signal,navigate) {
	const form=el('form'), button=el('button','Delete');
	button.type='submit'; button.disabled=true; button.setAttribute('aria-label','Delete '+row.address);
	asIconButton(button,'delete','danger');
	const error=el('p'); error.dataset.formError=''; error.setAttribute('role','alert');
	form.append(button,error);
	registerForm(form,{descriptor,signal,computed:{revision:()=>revision,id:()=>row.id},
		confirmation:()=>'Remove the saved IP alias '+row.address+'?',
		async execute(body) {
			await api.request(descriptor.path,{method:descriptor.method,command:'removeVirtualIp',body,signal});
			if (!signal.aborted) await navigate(page,'Virtual IP removed from the draft. Apply changes to update the interface.');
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
			settingsForm(content,{operation,descriptor:ops[operation],values:{role:'lan',mode:'ipalias',type:'single',...row,noexpand:row?.noexpand==='yes',revision:state.revision},
				title:'Edit Virtual IP',submit:'Save virtual IP',api,signal,alwaysSubmit:['mode','type','subnet_bits','noexpand'],
				sections:[{title:'Edit Virtual IP',icon:'virtual-ip',fields:['mode','role','type','address','subnet_bits','noexpand','description'],help:typeHelp}],
				saved:receipt=>navigate(permissions.virtualIps?page:page+'/edit/'+receipt.id,'Virtual IP saved. Apply changes to update the interface.')});
			const id=content.querySelector('input[name=id]'); if (id) { id.type='hidden'; id.closest('[data-field]').hidden=true; }
			typeFields(content.querySelector('form'));
		} else if (row) {
			content.append(table(['Virtual IP address','Interface','Type','Description'],[[shown(row),row.role.toUpperCase(),modes[row.mode??'ipalias'],row.description??'']]));
		} else content.append(el('p','Open an existing IP alias using its edit link.'));
		return;
	}
	content.append(...missingPrograms(state.missingPrograms));
	if (ops.createVirtualIp) content.append(link('Add virtual IP',page+'/edit'));
	const active=state.confirmed?.addresses ?? [];
	const owned=(role,address)=>active.some(link=>link.role===role && link.address===address);
	const actions=permissions.virtualIpEditor || ops.removeVirtualIp;
	const rows=state.addresses.map(row=>{
		const alias=(row.mode??'ipalias')==='ipalias';
		const cells=[shown(row),row.role.toUpperCase(),modes[row.mode??'ipalias'],row.description??'',
			!alias?'Not on the interface':!state.confirmed?'Unavailable':owned(row.role,row.address)?'Confirmed':'Saved'];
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
	if (rows.length) content.append(table(['Virtual IP address','Interface','Type','Description','Last confirmed',...(actions?['Actions']:[])],rows));
	else content.append(el('p','No virtual IPs are saved.'));
	const retired=active.filter(link=>!state.addresses.some(row=>row.address===link.address && row.role===link.role));
	if (retired.length) content.append(el('h2','Confirmed addresses pending removal'),
		table(['Virtual IP address','Interface'],retired.map(link=>[link.address,link.role.toUpperCase()])));
	if (!state.confirmed) content.append(el('p','The last confirmed configuration is unavailable.'));
	for (const [operation,title,revision] of [['applyVirtualIps','Apply changes',state.revision],
		['rollbackVirtualIps','Roll back',state.confirmed?.can_rollback?state.confirmed.active:null]]) {
		if (ops[operation] && revision) settingsForm(content,{operation,descriptor:ops[operation],values:{revision},title,submit:title,api,signal,
			saved:()=>navigate(page,operation==='applyVirtualIps'?'Virtual IP changes applied.':'Previous virtual IP configuration restored.')});
	}
}

export async function render(ctx) {
	const listing = ctx.subPath === '';
	if (!listing) ctx.setTitle('Edit virtual IP');
	await virtualIpsPage(ctx.target, ctx.api, ctx.signal, listing, ctx.permissions, table, ctx.navigate);
}
