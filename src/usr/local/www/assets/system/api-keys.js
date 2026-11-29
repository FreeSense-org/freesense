/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > REST API > All Keys and My API Keys (pinned restapi_keys.inc): one list with search, state and access filters, "Select
// unusable", bulk Revoke and Delete, per-row Revoke and Delete, and Create key in a modal. Search and filters run on the server.
import {el, button, labeled, choices, emptyState, errorOutput, toolbar as uiToolbar, toolbarFill, badge, banner, countLabel, pager,
	actionLink, asIconButton, hint, pageActions, rowActions, style} from '../shared/ui.js';
import {table} from '../shared/page-parts.js';
import {registerForm} from '../shared/commands.js';
import {message} from '../shared/language.js';

const names = {active:'Active',unavailable:'Unusable',revoked:'Revoked',expired:'Expired'};
const tones = {active:'pass',unavailable:'warn',revoked:'block',expired:'neutral'};

export async function apiKeysPage(content,api,signal,all,canSeeAll,signOut,permissions = {}) {
	const section = el('section');
	const apiPath = '/api/v1/system/rest-api/'+(all ? 'keys' : 'my-keys');
	const scope = all ? 'System' : 'My';
	const command = 'revoke'+scope+'ApiKey';
	const [first,registry] = await Promise.all([api.request(apiPath,{signal}),api.request('/api/v1/forms',{signal})]);
	if (signal.aborted) return;
	const notice = el('p'); notice.setAttribute('role','status');
	const warning = el('div'), view = el('div');
	section.append(notice,warning,view); content.append(section);
	const descriptor = registry.operations[command];
	const bulkRevoke = registry.operations['bulkRevoke'+scope+'ApiKeys'];
	const bulkDelete = registry.operations['bulkDelete'+scope+'ApiKeys'];
	const commandOf = new Map([[descriptor,command],[bulkRevoke,'bulkRevoke'+scope+'ApiKeys'],[bulkDelete,'bulkDelete'+scope+'ApiKeys']]);
	const dates = new Intl.DateTimeFormat(document.documentElement.lang,{dateStyle:'medium',timeStyle:'short'});
	const day = new Intl.DateTimeFormat(document.documentElement.lang,{dateStyle:'medium'});
	const filters = {q:'',state:'',access:''};
	const selected = new Map();
	let generation = 0, pageController, timer, creator = null;
	let liveSignal = signal;
	const keyLabel = key => key.id ? 'fsk_'+key.id : message('Unavailable');
	async function show(number) {
		const now = ++generation;
		const query = new URLSearchParams({page:String(number)});
		for (const [name,value] of Object.entries(filters)) if (value) query.set(name,value);
		try {
			const data = await api.request(apiPath,{signal,query});
			if (!signal.aborted && now === generation) render(data);
		} catch (error) {
			if (!signal.aborted && now === generation) notice.textContent = error.message;
		}
	}
	// The pinned page actions: Create key, then User Manager (every user's keys) or the API Explorer (own keys).
	const actions = [];
	if (all && permissions.userManager) actions.push(actionLink(message('User Manager'),'/system/user-manager','users'));
	if (!all && permissions.restApiExplorer) actions.push(actionLink(message('API Explorer'),'/system/rest-api/explorer','explorer'));
	const create = all ? 'createSystemApiKey' : 'createMyApiKey';
	if ((all || first.create) && registry.operations[create]) {
		const {createKeyAction} = await import('./create-api-key.js');
		if (signal.aborted) return;
		creator = createKeyAction(api,signal,registry.operations[create],first.create,async () => {
			const next = await api.request(apiPath,{signal});
			if (!signal.aborted) render(next);
			return next.create;
		},create,content);
		actions.push(creator.launch);
		section.prepend(creator.status);
	}
	pageActions(signal,...actions);

	function bulkBar(data) {
		const bar = uiToolbar(); bar.dataset.bulkBar = ''; bar.hidden = true;
		const text = el('span'); text.setAttribute('role','status');
		bar.append(text,toolbarFill());
		const make = (label,operation,confirmWord,kind) => {
			if (!operation) return;
			const form = el('form'), submit = el('button',message(label));
			style(submit,kind === 'danger' ? 'button.danger' : 'button.secondary','button.small'); submit.type = 'submit'; submit.disabled = true;
			form.append(submit,errorOutput()); bar.append(form);
			registerForm(form,{descriptor:operation,signal:liveSignal,computed:{keys:()=>[...selected.values()].map(key => key.id+':'+key.revision),confirmation:()=>confirmWord},
				confirmation:() => confirmWord === 'delete'
					? message('Delete the selected API keys? They stop working at once and are removed from the list.')
					: message('Revoke the selected API keys? They stop working at once and cannot be re-enabled; they stay listed until deleted.'),
				async execute(body) {
					const receipt = await api.request(operation.path,{method:operation.method,command:commandOf.get(operation),body,signal:liveSignal});
					if (signal.aborted) return;
					if (receipt.current) { signOut(); return; }
					notice.textContent = confirmWord === 'delete' ? message('{count} API key(s) deleted.',{count:receipt.deleted})
						: message('{count} API key(s) revoked. They no longer work and stay listed until deleted.',{count:receipt.revoked});
					selected.clear();
					await show(data.page);
				}});
		};
		make('Revoke',bulkRevoke,'revoke','secondary');
		make('Delete',bulkDelete,'delete','danger');
		bar.update = () => { bar.hidden = selected.size === 0; text.textContent = message('{count} selected',{count:selected.size}); };
		return bar;
	}
	const stack = (first_,...lines) => {
		const box = el('div'); box.append(first_);
		for (const line of lines) if (line) box.append(hint(line));
		return box;
	};
	function rowForm(data,key,label,title,operation,word,verb,iconName,kind) {
		const form = el('form'), submit = el('button',message(title));
		submit.type = 'submit'; submit.disabled = true;
		submit.setAttribute('aria-label',message(title)+' '+label);
		asIconButton(submit,iconName,kind);
		form.append(submit,errorOutput());
		const single = operation === bulkDelete;
		registerForm(form,{descriptor:operation,signal:liveSignal,
			computed:single ? {keys:()=>[key.id+':'+key.revision],confirmation:()=>'delete'} : {id:()=>key.id,revision:()=>key.revision,confirmation:()=>'revoke'},
			confirmation:()=>verb+(key.current ? ' '+message('This also signs you out.') : ''),
			async execute(body) {
				const receipt = await api.request(operation.path,{method:operation.method,command:commandOf.get(operation),body,signal:liveSignal});
				if (liveSignal.aborted) return;
				if (receipt.current) { signOut(); return; }
				notice.textContent = single ? message('API key deleted.') : message('API key revoked.');
				selected.delete(key.id);
				await show(data.page);
			}});
		return form;
	}
	function render(data) {
		pageController?.abort(); pageController = new AbortController();
		liveSignal = AbortSignal.any([signal,pageController.signal]);
		const filtering = Boolean(filters.q || filters.state || filters.access);
		const active = document.activeElement?.dataset?.keySearch !== undefined;
		view.replaceChildren();
		warning.replaceChildren();
		if (data.enabled === false) {
			const link = permissions.restApi ? el('a',message('Settings')) : undefined;
			if (link) { link.href = '/system/rest-api/settings'; link.dataset.page = ''; }
			warning.append(banner(message('The REST API is disabled. Keys can be created, but they only work once it is enabled.'),link,'warn'));
		}
		if (!data.keys.length && data.page === 1 && !filtering) {
			view.append(emptyState(message('No API keys yet.'),message('A key is shown only once, right after it is created.'),creator?.button()));
			return;
		}
		const toolbar = uiToolbar(), search = el('input');
		search.type = 'search'; search.value = filters.q; search.dataset.keySearch = ''; search.maxLength = 64;
		labeled(toolbar,all ? message('Search key, user or description') : message('Search key or description'),search);
		const state = choices({choices:['',...Object.keys(names)]},filters.state,{'':message('All states'),...Object.fromEntries(Object.entries(names).map(([k,v]) => [k,message(v)]))});
		const access = choices({choices:['','ro','rw']},filters.access,{'':message('Any access'),ro:message('Read-only'),rw:message('Read/write')});
		labeled(toolbar,message('Status'),state); labeled(toolbar,message('Access'),access);
		const bulk = Boolean(bulkRevoke || bulkDelete);
		const boxes = [];
		const choose = (index,on) => {
			const box = boxes[index];
			if (!box || box.disabled) return;
			box.checked = on;
			if (on) selected.set(data.keys[index].id,data.keys[index]); else selected.delete(data.keys[index].id);
		};
		const count = countLabel(message('key'),message('keys'));
		count.update(data.total);
		toolbar.append(toolbarFill(),count);
		const bar = bulkBar(data);
		if (bulk && data.unusable > 0) {
			const stale = button(message('Select unusable ({count})',{count:data.unusable}),() => {
				data.keys.forEach((key,index) => choose(index,key.state !== 'active'));
				bar.update();
			});
			stale.title = message('Select the revoked, expired and unusable keys');
			toolbar.append(stale);
		}
		const all_ = el('input'); all_.type = 'checkbox'; style(all_,'check'); all_.setAttribute('aria-label',message('Select all keys shown'));
		const headers = [...(bulk ? [''] : []),message('Key'),...(all ? [message('User')] : []),message('Status'),message('Access'),
			message('Created'),message('Last used'),'Actions'];
		const rows = data.keys.map(key => {
			const label = keyLabel(key), cells = [];
			if (bulk) {
				const box = el('input'); box.type = 'checkbox'; style(box,'check'); box.disabled = !key.revision;
				box.setAttribute('aria-label',message('Select key {key}',{key:label}));
				box.checked = Boolean(key.id && selected.has(key.id));
				box.addEventListener('change',() => { if (box.checked) selected.set(key.id,key); else selected.delete(key.id); bar.update(); });
				boxes.push(box); cells.push(box);
			}
			const name = el('code',label);
			cells.push(stack(name,key.description,key.current ? message('This key') : null));
			if (all) cells.push(key.owner ?? message('Unavailable'));
			cells.push(stack(badge(message(names[key.state] ?? 'Unusable'),tones[key.state] ?? 'neutral'),key.problem ? message(key.problem) : null));
			cells.push(stack(badge(message(key.readonly ? 'Read-only' : 'Read/write'),key.readonly ? 'neutral' : 'warn'),
				key.scopes?.length ? key.scopes.join(', ') : key.restricted ? message('Scope limited') : message('All of the user\'s scopes')));
			cells.push(stack(el('span',key.created === null ? '—' : dates.format(key.created*1000)),
				key.expires === null ? message('Never expires') : message('Expires {date}',{date:day.format(key.expires*1000)})));
			cells.push(key.lastUsed ? stack(el('span',dates.format(key.lastUsed.time*1000)),key.lastUsed.ip) : message('Never'));
			const buttons = rowActions();
			if (key.revision) {
				if (key.state !== 'revoked' && descriptor) buttons.append(rowForm(data,key,label,'Revoke',descriptor,'revoke',
					message('Revoke API key "{key}"? It stops working at once and cannot be re-enabled. It stays listed until it is deleted.',{key:label}),'revocation','secondary'));
				if (bulkDelete) buttons.append(rowForm(data,key,label,'Delete',bulkDelete,'delete',
					message('Delete API key "{key}"? It stops working at once and is removed from the list.',{key:label}),'delete','danger'));
			}
			cells.push(buttons);
			return cells;
		});
		const frame = table(headers,rows);
		if (bulk) frame.querySelector('thead th')?.replaceChildren(all_);
		all_.addEventListener('change',() => { data.keys.forEach((key,index) => choose(index,all_.checked)); bar.update(); });
		const empty = emptyState(message('No match'),message('No key matches these filters.'));
		empty.hidden = data.keys.length !== 0;
		frame.hidden = data.keys.length === 0;
		// A pending search belongs to this rendering of the controls: applied later it would undo a newer filter choice.
		const apply = () => { clearTimeout(timer); filters.q = search.value.trim(); filters.state = state.value; filters.access = access.value; show(1); };
		search.addEventListener('input',() => { clearTimeout(timer); timer = setTimeout(apply,250); });
		state.addEventListener('change',apply); access.addEventListener('change',apply);
		view.append(toolbar,bar,frame,empty);
		bar.update();
		view.append(pager(data.page,Math.max(1,Math.ceil(data.total/data.pageSize)),show));
		if (active) { search.focus(); search.setSelectionRange(search.value.length,search.value.length); }
	}
	render(first);
	if (!all) section.append(hint(message('A key can do exactly what your account can do in the GUI, and nothing more.')),
		hint(message('Use a read-only key and an expiry date where you can, and revoke keys you no longer use.')));
}
