/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {addLink, pageAdd, asIconButton, el, errorOutput, style} from '../shared/ui.js';
import {registerForm} from '../shared/commands.js';
import {settingsForm} from '../shared/settings-form.js';
import {message as translated} from '../shared/language.js';

const page = '/services/dns/access-lists';
const apiPath = '/api/v1' + page;
const actionName = value => value.replace('non_local','nonlocal').split('_').map(word=>word[0].toUpperCase()+word.slice(1)).join(' ');

function link(text,path) {
	const a = el('a',text); a.href = path; a.dataset.page = ''; return a;
}

function remove(row, revision, descriptor, api, signal, navigate) {
	const form = el('form'), button = el('button',translated('Delete'));
	button.type = 'submit'; button.disabled = true; button.setAttribute('aria-label',translated('Delete ') + row.name);
	asIconButton(button,'delete','danger');
	form.append(button,errorOutput());
	registerForm(form,{descriptor,signal,computed:{revision:()=>revision,id:()=>row.id},confirmation:()=>'Delete access list ' + row.name + '?',
		async execute(body) {
			await api.request(descriptor.path,{method:descriptor.method,command:'removeDnsAccessList',body,signal});
			if (!signal.aborted) await navigate(page,'Access list removed. Apply changes to update the resolver.');
		}});
	return form;
}

export async function dnsAccessPage(content, api, signal, listing, permissions, table, navigate) {
	const path = listing ? apiPath : apiPath + location.pathname.slice(page.length);
	const [data,registry] = await Promise.all([api.request(path,{signal}),api.request('/api/v1/forms',{signal})]);
	if (signal.aborted) return;
	const ops = registry.operations;
	if (listing) {
		content.append(el('h2',translated('Access Lists to Control Access to the DNS Resolver')));
		if (ops.createDnsAccessList) pageAdd(signal, content, addLink('Add access list', page + '/edit'));
		if (!data.rows.length) content.append(el('p',translated('No access lists yet.')));
		else content.append(table(['Access List Name','Action','Description','Actions'],data.rows.map(row=>{
			const actions = el('div'); style(actions, 'actions');
			actions.append(link((ops.editDnsAccessList?'Edit ':'View ')+row.name,page+'/edit/'+row.id));
			if (ops.removeDnsAccessList) actions.append(remove(row,data.revision,ops.removeDnsAccessList,api,signal,navigate));
			return [row.name,actionName(row.action),row.description,actions];
		})));
		if (ops.applyDnsAccessLists) settingsForm(content,{operation:'applyDnsAccessLists',descriptor:ops.applyDnsAccessLists,
			values:{revision:data.revision},title:'Apply access lists',submit:'Apply changes',api,signal,saved:()=>navigate(page,'Resolver access lists applied.')});
		return;
	}
	const row = data.row, operation = row ? 'editDnsAccessList' : 'createDnsAccessList';
	content.append(link('Back to Access Lists',page));
	if (!ops[operation]) {
		if (row) content.append(table(['Access List Name','Action','Description'],[[row.name,actionName(row.action),row.description]]),
			table(['Network / prefix','Description'],row.networks.map(network=>[network.network,network.description])));
		return;
	}
	content.append(
		el(
		'p',
		translated('The most specific network wins. Deny drops queries. Refuse sends REFUSED. The Nonlocal actions admit local data only. Allow Snoop also permits nonrecursive cache queries.')));
	settingsForm(content,{operation,descriptor:ops[operation],values:{action:'allow',description:'',networks:[{network:'',description:''}],...row,revision:data.revision},
		title:row?'Edit Access List':'New Access List',submit:'Save',api,signal,saved:()=>navigate(page,'Access list saved. Apply changes to update the resolver.')});
	const id = content.querySelector('input[name=id]'); if (id) { id.type = 'hidden'; id.closest('[data-field]').hidden = true; }
}
