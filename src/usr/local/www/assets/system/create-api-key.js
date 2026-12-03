/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// The Create API Key modal (pinned restapi_print_create_form): user lookup, description, read-only, scopes and expiry in one form,
// then the one-time display of the new key.
import {addButton, style, el, button, labeled, errorOutput, hint, modal} from '../shared/ui.js';
import {registerForm} from '../shared/commands.js';
import {message, formatDateTime} from '../shared/language.js';

export function createKeyAction(api,signal,registry,initial,refresh,command,host) {
	let delivering = false;
	// It cannot be closed while a created key is being delivered (the one-time secret must be shown).
	const keyModal = modal({className:'api-key-dialog', host, keep:true, canClose:()=>!delivering, onClose:()=>{ clear(); if (!signal.aborted) launch.focus(); }});
	const dialog = keyModal.dialog;
	host.append(dialog);
	const title = el('h2',message('Create API Key'));
	title.id = 'issue-key-heading'; keyModal.labelBy(title);
	const status = el('p'); status.setAttribute('role','status');
	let draft = initial, descriptor = registry, field = null, lookup = null;
	const administrative = Boolean(registry.recipientPath);
	const launch = addButton(message('Create key'),()=>open(),'');
	const buttons = [launch];
	function available() {
		const blocked = !administrative && (!draft || draft.atLimit);
		for (const item of buttons) item.disabled = blocked;
		status.textContent = !administrative && draft?.atLimit ? message('This account already has 20 API keys, including revoked keys.') : '';
	}
	function clear() {
		lookup?.abort(); lookup = null;
		if (field) { field.value = ''; field = null; }
		dialog.replaceChildren();
	}
	signal.addEventListener('abort',()=>{ clear(); keyModal.close(); },{once:true});

	function deliver(receipt,owner) {
		clear();
		title.textContent = message('API key created');
		dialog.append(title);
		if (administrative) dialog.append(el('p',message('This key acts as {user}.',{user:owner})));
		dialog.append(el('p',message('Copy this key now. It is shown only once and cannot be recovered.')));
		field = el('input');
		field.type = 'password'; field.readOnly = true; field.autocomplete = 'off'; field.spellcheck = false;
		field.setAttribute('data-lpignore','true'); field.setAttribute('data-1p-ignore','');
		field.value = receipt.token; labeled(dialog,message('New API key'),field);
		dialog.append(hint(message('Use it as a bearer token, for example:')),
			el('pre',"export FREESENSE_API_KEY='<paste the key>'\ncurl -H \"Authorization: Bearer $FREESENSE_API_KEY\" https://"+location.host+'/api/v1/session'));
		const actions = el('div'); style(actions, 'actions'); actions.classList.add('justify-content-end');
		const show = button(message('Show'),()=>{
			field.type = field.type === 'password' ? 'text' : 'password';
			show.textContent = field.type === 'password' ? message('Show') : message('Hide');
		});
		const feedback = el('p'); feedback.setAttribute('role','status');
		const copy = button(message('Copy'),async ()=>{
			try {
				if (!navigator.clipboard) throw new Error();
				await navigator.clipboard.writeText(field.value);
				feedback.textContent = message('Copied.');
			} catch {
				if (!field) return;
				field.type = 'text'; field.select(); show.textContent = message('Hide');
				feedback.textContent = message('Press your system copy shortcut to copy the selected key.');
			}
		});
		const done = button(message('Done, I have copied it'),()=>{ clear(); keyModal.close(true); },'');
		actions.append(show,copy,done); dialog.append(feedback,actions); done.focus();
	}

	// Everything below the user: it depends on the chosen owner's draft (scopes, read-only ceiling, expiry).
	function fields(body,actions) {
		const description = el('input'), readonly = el('input'), days = el('input');
		description.type = 'text'; description.name = 'description'; description.required = true; description.autocomplete = 'off';
		description.maxLength = descriptor.fields.description.maxBytes; description.placeholder = message('e.g. Ansible on mgmt01');
		readonly.type = 'checkbox'; readonly.checked = Boolean(draft.forceReadonly); readonly.disabled = readonly.checked; days.type = 'number';
		days.min = '1'; days.max = String(descriptor.fields.expiresDays?.max ?? 1); days.placeholder = message('never');
		if (!administrative) body.append(hint(message('The key acts as you ({user}).',{user:draft.owner})));
		labeled(body,message('Description'),description);
		body.append(hint(message('Where or what the key is used for, so it can be recognized and revoked later.')));
		body.append(errorOutput('description'));
		labeled(body,message('Read-only'),readonly);
		readonly.parentElement.classList.add('d-flex','gap-3');
		readonly.closest('[data-field]').append(hint(message('Only allow requests that do not change anything')));
		const modes = el('fieldset'); modes.append(el('legend',message('Scopes')));
		for (const value of descriptor.fields.scopeMode.choices) {
			const radio = el('input'); radio.type = 'radio'; radio.name = 'scopeMode'; radio.value = value;
			radio.checked = value === (draft.limited ? 'limited' : 'full');
			labeled(modes,value === 'full' ? message('Everything the user may do') : message('Only the scopes selected below'),radio);
			radio.parentElement.classList.add('d-flex','gap-3');
		}
		modes.append(hint(message('Scopes only narrow a key: it never gets more than its user holds. A write scope includes reading.')));
		body.append(modes,errorOutput('scopeMode'));
		const group = el('div'); style(group,'tableWrap'); group.dataset.scopeTable = '';
		const table = el('table'); style(table,'table');
		const head = table.createTHead().insertRow();
		for (const heading of ['Area','Read','Write']) { const th=el('th',message(heading)); th.scope='col'; head.append(th); }
		const tbody = table.createTBody(), selections = [], scopeError = errorOutput('scopes');
		const allowed = new Set(descriptor.fields.scopes.items.choices ?? []);
		for (const [area,name] of Object.entries(draft.areas)) {
			const row = tbody.insertRow(), heading = el('th',name); heading.scope='row'; row.append(heading);
			heading.append(' ',el('code',area));
			for (const action of ['read','write']) {
				const cell = row.insertCell(), scope = area+':'+action;
				if (!allowed.has(scope)) { cell.textContent = '—'; continue; }
				const box = el('input'); box.type = 'checkbox'; box.value = scope; style(box,'check');
				box.setAttribute('aria-label',action+' '+name); cell.append(box); selections.push(box);
			}
		}
		const mode = ()=>modes.querySelector('input:checked').value;
		const sync = ()=>{
			group.hidden = mode() !== 'limited';
			if (group.hidden || selections.some(box=>box.checked)) scopeError.textContent = '';
		};
		group.append(table); body.append(group,scopeError);
		modes.addEventListener('change',sync); group.addEventListener('change',sync); sync();
		if (descriptor.fields.expiresDays) {
			labeled(body,message('Expires after (days)'),days);
			body.append(hint(draft.expires === null ? message('Leave empty for a key that does not expire.') : message(
				'Leave empty to use the account or issuing credential expiry on {date}.',{date:formatDateTime(draft.expires)})));
		}
		body.append(errorOutput('expiresDays'));
		return {description,computed:{revision:()=>draft.revision,recipientUid:()=>draft.recipientUid,readonly:()=>readonly.checked,
			scopes:()=>mode() === 'limited' ? selections.filter(box=>box.checked).map(box=>box.value) : [],
			expiresDays:()=>days.value === '' ? undefined : days.valueAsNumber}};
	}

	function open() {
		if (launch.disabled) return;
		clear();
		if (administrative) { draft = null; descriptor = registry; }
		title.textContent = message('Create API Key');
		dialog.append(title);
		const form = el('form'), body = el('div'), note = el('p'); note.setAttribute('role','status');
		const search = el('input'), list = el('select');
		if (administrative) {
			dialog.append(hint(message('The key acts as the user you choose.')));
			search.type='search'; search.maxLength=32; search.autocomplete='off'; search.placeholder = message('Type a user name');
			search.setAttribute('aria-label',message('Find a local user'));
			const lookupRow = el('div');
			labeled(lookupRow,message('Find a local user'),search);
			form.append(lookupRow.firstElementChild);
			labeled(form,message('User'),list);
			form.append(hint(message('The key acts as this local user and gets exactly the user\'s GUI privileges. ' +
				'Only users with "System > REST API access" are listed.')));
			form.append(note);
		}
		const actions = el('div'); style(actions, 'actions'); actions.classList.add('justify-content-end');
		const cancel = button(message('Cancel'),()=>keyModal.close()), submit = addButton(message('Create key'));
		submit.type = 'submit'; submit.disabled = true; actions.append(cancel,submit);
		form.append(body,hint(message('The key is shown only once, right after it is created.')),errorOutput(),actions);
		dialog.append(form);
		let computed = {};
		const register = () => registerForm(form,{descriptor,signal,computed:Object.fromEntries(Object.keys(computed).map(name => [name,()=>computed[name]()])),
			async execute(sent) {
				delivering = true; cancel.disabled = true; list.disabled = true;
				const owner = draft.owner;
				try {
					const result = await api.request(descriptor.path,{method:descriptor.method,command,body:sent,signal});
					if (signal.aborted) return;
					deliver(result,owner);
					// A failed inventory refresh must never hide or repeat a successful one-time delivery.
					draft = null; available();
					try { draft = await refresh(); if (!signal.aborted) available(); }
					catch { if (!signal.aborted) status.textContent = message('Refresh the inventory before creating another key.'); }
				} finally { delivering = false; cancel.disabled = false; list.disabled = false; }
			}});
		const show = () => {
			body.replaceChildren();
			const built = fields(body);
			computed = built.computed;
			register();
			return built.description;
		};
		if (!administrative) {
			const description = show();
			keyModal.open(description);
			return;
		}
		async function request(query) {
			lookup?.abort(); lookup=new AbortController();
			const live=AbortSignal.any([signal,lookup.signal]);
			try { return await api.request(registry.recipientPath,{query:new URLSearchParams(query),signal:live}); }
			catch (error) { if (!live.aborted) note.textContent=error.message; return null; }
		}
		const choose = async () => {
			draft = null; body.replaceChildren(); submit.disabled = true;
			const chosen = list.value;
			if (chosen === '') return;
			const detail = await request({uid:chosen});
			if (!detail || !dialog.open || !list.isConnected || list.value !== chosen) return;
			if (detail.atLimit || !detail.form) {
				note.textContent = detail.atLimit ? message('This account already has 20 API keys, including revoked keys.') : message('This account has no scopes available to this issuer.');
				return;
			}
			draft = detail; descriptor = detail.form; show();
		};
		const results = async () => {
			list.replaceChildren(new Option(message('(choose a user)'),'')); note.textContent=''; body.replaceChildren(); submit.disabled = true;
			if (!/^[A-Za-z0-9_.@-]{0,32}$/.test(search.value)) { lookup?.abort(); note.textContent=message('Enter a valid local username.'); return; }
			const result = await request({search:search.value});
			if (!result || !dialog.open || !search.isConnected) return;
			for (const owner of result.owners) list.add(new Option(owner.name,String(owner.uid)));
			note.textContent = result.more ? message('Showing the first 20 users. Refine the name to see more.') : result.owners.length ? '' : message('No eligible local users match.');
			if (result.owners.length === 1 && !result.more) { list.value = String(result.owners[0].uid); await choose(); }
		};
		search.addEventListener('input',results); list.addEventListener('change',choose);
		keyModal.open(search);
		void results();
	}
	available();
	return {launch,status,button:() => { const item = addButton(message('Create key'),()=>open(),'secondary'); buttons.push(item); available(); return item; }};
}
