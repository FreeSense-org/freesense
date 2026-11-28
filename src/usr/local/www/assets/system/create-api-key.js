/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {style, el, button, labeled, errorOutput, modal} from '../shared/ui.js';
import {registerForm} from '../shared/commands.js';

export function createKeyPanel(api,signal,registry,initial,refresh,command='createMyApiKey') {
	const panel = el('div'), title = el('h2','Create API Key');
	let delivering = false;
	// The shared modal(); it cannot be closed while a created key is being delivered (the one-time secret must be shown).
	const keyModal = modal({className:'api-key-dialog', host:panel, keep:true, canClose:()=>!delivering, onClose:()=>{ clear(); if (!signal.aborted) launch.focus(); }});
	const dialog = keyModal.dialog;
	title.id = 'issue-key-heading'; keyModal.labelBy(title);
	const message = el('p'); message.setAttribute('role','status');
	let draft = initial, descriptor = registry, field = null, lookup = null;
	const administrative = Boolean(registry.recipientPath);
	const launch = button('Create key',()=>administrative ? choose() : open());
	launch.className = ''; panel.append(launch,message,dialog);
	function available() {
		launch.disabled = !administrative && (!draft || draft.atLimit);
		message.textContent = !administrative && draft?.atLimit ? 'This account already has 20 API keys, including revoked keys.' : '';
	}
	function clear() {
		lookup?.abort(); lookup = null;
		if (field) { field.value = ''; field = null; }
		dialog.replaceChildren();
	}
	signal.addEventListener('abort',()=>{ clear(); keyModal.close(); },{once:true});

	function deliver(receipt) {
		clear();
		title.textContent = 'API key created';
		dialog.append(title);
		if (administrative) dialog.append(el('p','This key acts as '+draft.owner+'.'));
		dialog.append(el('p','Copy this key now. It is shown only once and cannot be recovered.'));
		field = el('input');
		field.type = 'password'; field.readOnly = true; field.autocomplete = 'off'; field.spellcheck = false;
		field.setAttribute('data-lpignore','true'); field.setAttribute('data-1p-ignore','');
		field.value = receipt.token; labeled(dialog,'New API key',field);
		const actions = el('div'); style(actions, 'actions');
		const show = button('Show',()=>{
			field.type = field.type === 'password' ? 'text' : 'password';
			show.textContent = field.type === 'password' ? 'Show' : 'Hide';
		});
		const feedback = el('p'); feedback.setAttribute('role','status');
		const copy = button('Copy',async ()=>{
			try {
				if (!navigator.clipboard) throw new Error();
				await navigator.clipboard.writeText(field.value);
				feedback.textContent = 'Copied.';
			} catch {
				if (!field) return;
				field.type = 'text'; field.select(); show.textContent = 'Hide';
				feedback.textContent = 'Press your system copy shortcut to copy the selected key.';
			}
		});
		const done = button('Done, I have copied it',()=>{ clear(); keyModal.close(true); });
		actions.append(show,copy,done); dialog.append(actions,feedback); done.focus();
	}

	async function choose() {
		if (delivering) return;
		clear(); draft=null; descriptor=registry; title.textContent='Create API Key';
		const search=el('input'), list=el('select'), note=el('p'), actions=el('div');
		search.type='search'; search.maxLength=32; search.autocomplete='off';
		list.setAttribute('aria-label','Eligible local user'); note.setAttribute('role','status');
		dialog.append(title); labeled(dialog,'Find a local user',search); labeled(dialog,'User',list);
		const next=button('Continue',select); next.disabled=true;
		style(actions, 'actions'); actions.append(button('Cancel',()=>keyModal.close()),next);
		dialog.append(note,actions); keyModal.open(search);
		async function request(query) {
			lookup?.abort(); lookup=new AbortController();
			const live=AbortSignal.any([signal,lookup.signal]);
			try { return await api.request(registry.recipientPath,{query:new URLSearchParams(query),signal:live}); }
			catch (error) { if (!live.aborted) note.textContent=error.message; return null; }
		}
		async function results() {
			list.replaceChildren(new Option('(choose a user)','')); next.disabled=true; note.textContent='';
			if (!/^[A-Za-z0-9_.@-]{0,32}$/.test(search.value)) { lookup?.abort(); note.textContent='Enter a valid local username.'; return; }
			const result=await request({search:search.value});
			if (!result || !dialog.open || !search.isConnected) return;
			for (const owner of result.owners) list.add(new Option(owner.name,String(owner.uid)));
			if (result.owners.length===1 && !result.more) list.value=String(result.owners[0].uid);
			next.disabled=list.value==='';
			note.textContent=result.more ? 'Showing the first 20 users. Refine the name to see more.' : result.owners.length ? '' : 'No eligible local users match.';
		}
		async function select() {
			next.disabled=true;
			const chosen=list.value, detail=await request({uid:chosen});
			if (!detail || !dialog.open || !search.isConnected || list.value!==chosen) return;
			if (detail.atLimit || !detail.form) {
				note.textContent=detail.atLimit ? 'This account already has 20 API keys, including revoked keys.' : 'This account has no scopes available to this issuer.';
				return;
			}
			draft=detail; descriptor=detail.form; open();
		}
		search.addEventListener('input',results); list.addEventListener('change',()=>{lookup?.abort(); next.disabled=list.value==='';});
		await results();
	}

	function open() {
		if (launch.disabled) return;
		clear(); title.textContent = 'Create API Key';
		const form = el('form'), description = el('input'), readonly = el('input'), days = el('input');
		description.type = 'text'; description.name = 'description'; description.required = true; description.autocomplete = 'off';
		description.maxLength = descriptor.fields.description.maxBytes;
		readonly.type = 'checkbox'; readonly.checked = Boolean(draft.forceReadonly); readonly.disabled = readonly.checked; days.type = 'number';
			days.min = '1'; days.max = String(descriptor.fields.expiresDays?.max ?? 1);
		dialog.append(title,el('p','This key acts as '+draft.owner+'.'));
		const changeOwner = administrative ? button('Change user',choose) : null;
		if (changeOwner) dialog.append(el('p','Access is limited to the API and page grants you share with this user.'),changeOwner);
		dialog.append(form);
		labeled(form,'Description',description); form.append(errorOutput('description'));
		labeled(form,'Read-only',readonly);
		const modes = el('fieldset'); modes.append(el('legend','Scopes'));
		for (const value of descriptor.fields.scopeMode.choices) {
			const radio = el('input'); radio.type = 'radio'; radio.name = 'scopeMode'; radio.value = value;
			radio.checked = value === (draft.limited ? 'limited' : 'full');
			labeled(modes,value === 'full' ? 'Everything the user may do' : 'Only the scopes selected below',radio);
		}
		form.append(modes,errorOutput('scopeMode'));
		const group = el('fieldset'); group.append(el('legend','Allowed scopes'));
		const table = el('table'), head = table.createTHead().insertRow();
		for (const heading of ['Area','Read','Write']) { const th=el('th',heading); th.scope='col'; head.append(th); }
		const tbody = table.createTBody(), selections = [], scopeError = errorOutput('scopes');
		const allowed = new Set(descriptor.fields.scopes.items.choices ?? []);
		for (const [area,name] of Object.entries(draft.areas)) {
			const row = tbody.insertRow(), heading = el('th',name); heading.scope='row'; row.append(heading);
			for (const action of ['read','write']) {
				const cell = row.insertCell(), scope = area+':'+action;
				if (!allowed.has(scope)) { cell.textContent = '\u2014'; continue; }
				const box = el('input'); box.type = 'checkbox'; box.value = scope;
				box.setAttribute('aria-label',action+' '+name); cell.append(box); selections.push(box);
			}
		}
		const mode = ()=>modes.querySelector('input:checked').value;
		const sync = ()=>{
			group.hidden = mode() !== 'limited';
			if (group.hidden || selections.some(box=>box.checked)) scopeError.textContent = '';
		};
		group.append(table); form.append(group,scopeError);
		modes.addEventListener('change',sync); group.addEventListener('change',sync); sync();
		if (descriptor.fields.expiresDays) labeled(form,'Expires after (days)',days);
		form.append(el('p',draft.expires === null ? 'Leave empty for a key that does not expire.'
			 : (
			 	administrative ? 'Leave empty to use the account or issuing credential expiry on ' : 'Leave empty to inherit the issuing key’s expiry on ')+new Date(
			 	draft.expires*1000).toLocaleString()+'.'),errorOutput('expiresDays'));
		const actions = el('div'); style(actions, 'actions');
		const cancel = button('Cancel',()=>keyModal.close()), submit = el('button','Create key');
		submit.type = 'submit'; submit.disabled = true; actions.append(cancel,submit);
		form.append(actions,errorOutput());
		registerForm(form,{descriptor,signal,computed:{revision:()=>draft.revision,recipientUid:()=>draft.recipientUid,readonly:()=>readonly.checked,
			scopes:()=>mode() === 'limited' ? selections.filter(box=>box.checked).map(box=>box.value) : [],
			expiresDays:()=>days.value === '' ? undefined : days.valueAsNumber},
			async execute(body) {
				delivering = true; cancel.disabled = true; if (changeOwner) changeOwner.disabled = true;
				try {
					const result = await api.request(descriptor.path,{method:descriptor.method,command,body,signal});
					if (signal.aborted) return;
					deliver(result);
					// A failed inventory refresh must never hide or repeat a successful one-time delivery.
					draft = null; available();
					try { draft = await refresh(); if (!signal.aborted) available(); }
					catch { if (!signal.aborted) message.textContent = 'Refresh the inventory before creating another key.'; }
				} finally { delivering = false; cancel.disabled = false; if (changeOwner) changeOwner.disabled = false; }
			}});
		keyModal.open(description);
	}
	available();
	return panel;
}
