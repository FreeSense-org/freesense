/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > REST API > All Keys and My API Keys. Search and filters run on the server over the whole inventory; rows have details,
// a Revoke and a Delete, and a selection can be revoked or deleted together.
import {style, el, button, labeled, choices, emptyState, errorOutput, toolbar as uiToolbar, badge, countLabel, pager} from '../shared/ui.js';
import {registerForm} from '../shared/commands.js';
import {message} from '../shared/language.js';

const names = {active:'Active',unavailable:'Unusable',revoked:'Revoked',expired:'Expired'};
const tones = {active:'pass',unavailable:'warn',revoked:'block',expired:'neutral'};

export async function apiKeysPage(content,api,signal,all,canSeeAll,signOut) {
	const section = el('section');
	const apiPath = '/api/v1/system/rest-api/'+(all ? 'keys' : 'my-keys');
	const scope = all ? 'System' : 'My';
	const command = 'revoke'+scope+'ApiKey';
	const [first,registry] = await Promise.all([api.request(apiPath,{signal}),api.request('/api/v1/forms',{signal})]);
	if (signal.aborted) return;
	section.className = 'settings-form';
	const notice = el('p'); notice.setAttribute('role','status');
	const view = el('div');
	section.append(notice,view); content.append(section);
	const descriptor = registry.operations[command];
	const bulkRevoke = registry.operations['bulkRevoke'+scope+'ApiKeys'];
	const bulkDelete = registry.operations['bulkDelete'+scope+'ApiKeys'];
	const commandOf = new Map([[descriptor,command],[bulkRevoke,'bulkRevoke'+scope+'ApiKeys'],[bulkDelete,'bulkDelete'+scope+'ApiKeys']]);
	const dates = new Intl.DateTimeFormat(document.documentElement.lang,{dateStyle:'medium',timeStyle:'short'});
	const filters = {q:'',state:'',access:''};
	const selected = new Map();
	let generation = 0, pageController, current = first, timer;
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
	function detailRows(key) {
		const list = el('dl'); list.dataset.keyDetails = '';
		const add = (label,value) => { const pair = el('div'); pair.append(el('dt',message(label)),el('dd',value)); list.append(pair); };
		add('Key ID',keyLabel(key));
		if (all) add('User',key.owner ?? message('Unavailable'));
		add('Description',key.description ?? '—');
		add('Status',message(names[key.state] ?? 'Unusable'));
		add('Access',key.readonly ? message('Read-only') : message('Read/write'));
		add('Scopes',key.scopes?.length ? key.scopes.join(', ') : message('All of the user\'s privileges'));
		add('Created',key.created === null ? '—' : dates.format(key.created*1000));
		add('Expires',key.expires === null ? message('Never') : dates.format(key.expires*1000));
		if (key.current) add('Used by',message('This key signs this page in.'));
		return list;
	}
	function bulkBar(data) {
		const bar = uiToolbar(); bar.dataset.bulkBar = ''; bar.hidden = true;
		const text = el('span'); text.setAttribute('role','status');
		bar.append(text);
		const make = (label,operation,confirmWord,kind) => {
			if (!operation) return;
			const form = el('form'), submit = el('button',message(label));
			style(submit,kind === 'danger' ? 'button.danger' : 'button.secondary'); submit.type = 'submit'; submit.disabled = true;
			form.append(submit,errorOutput()); bar.append(form);
			registerForm(form,{descriptor:operation,signal:live(),computed:{keys:()=>[...selected.values()].map(key => key.id+':'+key.revision),confirmation:()=>confirmWord},
				confirmation:() => confirmWord === 'delete'
					? message('Delete {count} API keys? They stop working at once and are removed from the list.',{count:selected.size})
					: message('Revoke {count} API keys? They stop working at once and stay listed until deleted.',{count:selected.size}),
				async execute(body) {
					const receipt = await api.request(operation.path,{method:operation.method,command:commandOf.get(operation),body,signal:live()});
					if (signal.aborted) return;
					if (receipt.current) { signOut(); return; }
					notice.textContent = confirmWord === 'delete' ? message('{count} API keys deleted.',{count:receipt.deleted}) : message('{count} API keys revoked.',{count:receipt.revoked});
					selected.clear();
					await show(data.page);
				}});
		};
		make('Revoke selected',bulkRevoke,'revoke','secondary');
		make('Delete selected',bulkDelete,'delete','danger');
		bar.update = () => { bar.hidden = selected.size === 0; text.textContent = message('{count} selected',{count:selected.size}); };
		return bar;
	}
	let liveSignal = signal;
	const live = () => liveSignal;
	function render(data) {
		current = data;
		pageController?.abort(); pageController = new AbortController();
		liveSignal = AbortSignal.any([signal,pageController.signal]);
		const filtering = Boolean(filters.q || filters.state || filters.access);
		const active = document.activeElement?.dataset?.keySearch !== undefined;
		view.replaceChildren();
		if (!data.keys.length && data.page === 1 && !filtering) { view.append(emptyState(message('No API keys yet.'))); return; }
		const toolbar = uiToolbar(), search = el('input');
		search.type = 'search'; search.value = filters.q; search.dataset.keySearch = ''; search.maxLength = 64;
		labeled(toolbar,all ? message('Search key, user or description') : message('Search key or description'),search);
		const state = choices({choices:['',...Object.keys(names)]},filters.state,{'':message('All states'),...Object.fromEntries(Object.entries(names).map(([k,v]) => [k,message(v)]))});
		const access = choices({choices:['','ro','rw']},filters.access,{'':message('Any access'),ro:message('Read-only'),rw:message('Read/write')});
		labeled(toolbar,message('Status'),state); labeled(toolbar,message('Access'),access);
		const count = countLabel(message('key'),message('keys')); count.update(data.total);
		toolbar.append(count);
		const bar = bulkBar(data);
		const frame = el('div'), table = el('table'), header = table.createTHead().insertRow();
		style(frame, 'tableWrap'), frame.dataset.tableWrap = ''; frame.append(table);
		const bulk = Boolean(bulkRevoke || bulkDelete);
		const all_ = el('input'); all_.type = 'checkbox'; all_.setAttribute('aria-label',message('Select all keys shown'));
		const columns = [...(bulk ? [all_] : []),message('Key'),...(all ? [message('User')] : []),message('Status'),message('Access'),
			message('Created'),message('Expires'),message('Actions')];
		for (const column of columns) { const th = el('th'); th.scope = 'col'; if (typeof column === 'string') th.textContent = column; else th.append(column); header.append(th); }
		const body = table.createTBody(), boxes = [];
		for (const key of data.keys) {
			const row = body.insertRow(), label = keyLabel(key);
			if (bulk) {
				const cell = row.insertCell(), box = el('input'); box.type = 'checkbox'; box.disabled = !key.revision;
				box.setAttribute('aria-label',message('Select key {key}',{key:label}));
				box.checked = Boolean(key.id && selected.has(key.id));
				box.addEventListener('change',() => { if (box.checked) selected.set(key.id,key); else selected.delete(key.id); bar.update(); });
				cell.append(box); boxes.push(box);
			}
			const ident = row.insertCell();
			ident.append(el('code',label));
			if (key.description) ident.append(el('br'),el('small',key.description));
			if (key.current) ident.append(document.createTextNode(' · '+message('This key')));
			if (all) row.insertCell().textContent = key.owner ?? message('Unavailable');
			row.insertCell().append(badge(message(names[key.state] ?? 'Unusable'),tones[key.state] ?? 'neutral'));
			row.insertCell().textContent = (key.readonly ? message('Read-only') : message('Read/write'))+(key.restricted ? ' · '+message('Scope limited') : '');
			row.insertCell().textContent = key.created === null ? '—' : dates.format(key.created*1000);
			row.insertCell().textContent = key.expires === null ? '—' : dates.format(key.expires*1000);
			const cell = row.insertCell(), detail = body.insertRow(); detail.hidden = true;
			const detailCell = detail.insertCell(); detailCell.colSpan = columns.length; detailCell.append(detailRows(key));
			const toggle = button(message('Details'),() => { detail.hidden = !detail.hidden; toggle.setAttribute('aria-expanded',String(!detail.hidden)); });
			toggle.setAttribute('aria-expanded','false'); toggle.setAttribute('aria-label',message('Details of {key}',{key:label}));
			style(toggle,'button.small');
			cell.append(toggle);
			if (!key.revision) continue;
			const rowForm = (title,operation,word,verb) => {
				if (!operation) return;
				const form = el('form'), submit = el('button',message(title));
				style(submit,'button.small',word === 'delete' ? 'button.danger' : 'button.secondary'); submit.type = 'submit'; submit.disabled = true;
				submit.setAttribute('aria-label',message(title)+' '+label);
				style(form, 'actions'); form.style.display = 'inline-flex';
				form.append(submit,errorOutput()); cell.append(form);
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
			};
			if (key.state !== 'revoked') rowForm('Revoke',descriptor,'revoke',message('Revoke API key “{key}”? It stops working immediately and stays listed.',{key:label}));
			rowForm('Delete',bulkDelete,'delete',message('Delete API key “{key}”? It stops working immediately and is removed from the list.',{key:label}));
		}
		all_.addEventListener('change',() => {
			data.keys.forEach((key,index) => {
				const box = boxes[index];
				if (!box || box.disabled) return;
				box.checked = all_.checked;
				if (all_.checked) selected.set(key.id,key); else selected.delete(key.id);
			});
			bar.update();
		});
		const empty = emptyState(message('No match'),message('No key matches these filters.'));
		empty.hidden = data.keys.length !== 0;
		frame.hidden = data.keys.length === 0;
		// A pending search belongs to this rendering of the controls: applied later it would undo a newer filter choice.
		const apply = () => { clearTimeout(timer); filters.q = search.value.trim(); filters.state = state.value; filters.access = access.value; show(1); };
		search.addEventListener('input',() => { clearTimeout(timer); timer = setTimeout(apply,250); });
		state.addEventListener('change',apply); access.addEventListener('change',apply);
		view.append(toolbar,bar,frame,empty);
		bar.update();
		const last = Math.max(1,Math.ceil(data.total/data.pageSize));
		view.append(pager(data.page,last,show));
		if (active) { search.focus(); search.setSelectionRange(search.value.length,search.value.length); }
	}
	const create = all ? 'createSystemApiKey' : 'createMyApiKey';
	if ((all || first.create) && registry.operations[create]) {
		const {createKeyPanel} = await import('./create-api-key.js');
		if (signal.aborted) return;
		const panel = await createKeyPanel(api,signal,registry.operations[create],first.create,async () => {
			const next = await api.request(apiPath,{signal});
			if (!signal.aborted) render(next);
			return next.create;
		},create);
		section.insertBefore(panel,notice);
	}
	render(first);
}
