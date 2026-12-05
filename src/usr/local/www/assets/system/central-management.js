/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > Central Management on the node: membership status, the "Add to fleet" stepper (paste, check, join key, review, join,
// approve, done) with the manual link-and-key path, and leaving the fleet. The browser checks the same formats as the appliance
// (fleetInvitation, fleetJoinKeyOrEmpty); the invitation and the key are write-only and are never shown again.
import {fleetInvitation, validFormat} from '/assets/shared/formats.js';
import {message as t, formatDateTime} from '/assets/shared/language.js';
import {notify} from '/assets/shared/notify.js';
import {actions, badge, button, el, errorOutput, helpNote, labeled, panel} from '/assets/shared/ui.js';

const STATES = {
	'not enrolled': ['Not enrolled', 'neutral'], 'seed ready': ['Factory seed ready', 'info'], 'awaiting approval': ['Awaiting controller approval', 'warn'],
	'completing': ['Completing enrollment', 'warn'], 'enrolled': ['Enrolled', 'pass'], 'needs attention': ['Needs attention', 'block']
};
const TRANSPORTS = {tunnel: 'Fleet tunnel', tailscale: 'Tailscale', direct: 'Direct'};
const STEPS = ['paste', 'check', 'key', 'review', 'join', 'approve', 'done'];
const STEP_LABELS = {paste: 'Paste', check: 'Check', key: 'Join key', review: 'Review', join: 'Join', approve: 'Approve', done: 'Done'};
const HELP = {
	'seed ready': 'The installer staged an invitation. Enter its join key, review and join.',
	'awaiting approval': 'Ask the controller administrator to approve this firewall when the controller shows the same number.',
	'completing': 'The controller approved this firewall. Select Check approval to finish.',
	'needs attention': 'Check the Factory handoff, the private identity and the local Fleet monitor credential at the console (freesense-fleet status).'
};

export function renderPage({target, detail, api, signal, operations, settingsForm}) {
	const wizard = {view: 'guided', step: 'paste', invitation: '', key: '', checked: null, done: false};
	let values = detail.values;
	let received = Date.now(), expiryTimer;
	signal.addEventListener('abort',()=>clearTimeout(expiryTimer),{once:true});
	const allowed = name => Boolean(operations['package.fleet.' + name]);

	async function call(name, body = {}) {
		const command = 'package.fleet.' + name;
		const descriptor = operations[command];
		if (!descriptor) throw new Error(t('Your key does not allow this Fleet action.'));
		return api.request(descriptor.path, {method: descriptor.method, command, body, signal});
	}

	async function refresh() {
		const result = await api.request('/api/v1/packages/fleet', {signal});
		if (!signal.aborted) { values = result.values; received = Date.now(); draw(); }
	}

	// One action button with its own busy state and error line. `run` returns the follow-up (usually a refresh).
	function action(label, run, {kind = 'secondary', confirmation = '', busy = '', error} = {}) {
		const control = button(t(label), async () => {
			if (confirmation && !window.confirm(t(confirmation))) return;
			control.disabled = true;
			const idle = control.textContent;
			if (busy) control.textContent = t(busy);
			error.textContent = '';
			try { await run(); } catch (failure) {
				if (!signal.aborted) error.textContent = failure.fields && Object.values(failure.fields)[0] || failure.message;
			} finally {
				if (control.isConnected) { control.disabled = false; control.textContent = idle; }
			}
		}, kind);
		return control;
	}

	function row(parent, label, value, {mono = false} = {}) {
		const output = el('output', value);
		if (mono) output.dataset.mono = '';
		labeled(parent, t(label), output);
		return output;
	}

	function membership() {
		const [label, tone] = STATES[values.state] ?? STATES['needs attention'];
		const box = panel(t('Fleet membership'));
		box.dataset.fleetMembership = '';
		const state = el('output');
		state.append(badge(t(label), tone));
		labeled(box, t('Status'), state);
		for (const [name, value, mono] of [['Controller', values.controller], ['Node ID', values.node, true], ['Role', values.role ? t(values.role) : ''],
			['Management connection', values.management ? t(values.management) : ''], ['Controller fingerprint', values.fingerprint, true],
			['Factory mode', values.mode ? t(values.mode) : ''], ['Invitation transport', values.transport ? t(TRANSPORTS[values.transport] ?? values.transport) : '']]) {
			if (value) row(box, name, value, {mono});
		}
		if (HELP[values.state]) box.append(helpNote(t(HELP[values.state])));
		if (!allowed('resume') && values.code) row(box, 'Comparison number', values.code, {mono: true});
		const error = errorOutput();
		box.append(error, navigation(action('Refresh', refresh, {error})));
		return box;
	}

	// ---- The stepper -------------------------------------------------------------------------------------------------------------

	function startStep() {
		if (values.state === 'seed ready') {
			if (values.mode === 'unattended') return 'review';
			return ['key', 'review'].includes(wizard.step) ? wizard.step : 'key';
		}
		if (values.state === 'awaiting approval' || values.state === 'completing') return 'approve';
		return wizard.done ? 'done' : ['approve', 'done'].includes(wizard.step) ? 'paste' : wizard.step;
	}

	// The key step is not needed when the invitation brought the key (or a Factory seed carries it).
	function keySkipped() {
		return values.state === 'seed ready' ? values.mode === 'unattended' : Boolean(wizard.checked?.keyInInvitation) && wizard.key === '';
	}

	function stepper(current) {
		const list = el('ol');
		list.dataset.stepper = '';
		list.setAttribute('aria-label', t('Add to fleet'));
		const index = STEPS.indexOf(current);
		STEPS.forEach((name, position) => {
			const item = el('li', t(STEP_LABELS[name]));
			item.dataset.step = name;
			item.dataset.state = name === current ? 'current' : position < index ? 'done' : 'todo';
			if (name === 'key' && keySkipped()) item.dataset.state = 'skipped';
			if (name === current) item.setAttribute('aria-current', 'step');
			list.append(item);
		});
		return list;
	}

	function navigation(...controls) {
		const bar = actions();
		bar.dataset.stepNav = '';
		bar.append(...controls);
		return bar;
	}

	function goto(step) { wizard.step = step; draw(); }

	function invitationField(box, error) {
		const input = el('textarea');
		input.rows = 4;
		input.name = 'invitation';
		input.autocomplete = 'off';
		input.spellcheck = false;
		input.placeholder = t('FreeSense Fleet invitation') + '\nhttps://fleet.example.net:8443/fleet/join#...\n' + t('Join key') + ': FLT-XXXX-XXXX-XXXX-XXXX-XXXX';
		input.value = wizard.invitation;
		labeled(box, t('Invitation'), input);
		box.append(helpNote(t('On the controller, create an invitation and copy it for the firewall. A link alone works too; you then type the key in a later step.')));
		return input;
	}

	function pasteStep() {
		const box = panel(t('1. Paste the invitation'));
		const error = errorOutput();
		const input = invitationField(box, error);
		box.append(error);
		const next = action('Next: check it', async () => {
			wizard.invitation = input.value.trim();
			if (!fleetInvitation(wizard.invitation)) throw new Error(t('This is not a Fleet invitation. Paste the link and key the controller showed.'));
			wizard.checked = await call('check', {invitation: wizard.invitation});
			wizard.step = 'check';
			draw();
		}, {kind: '', error});
		box.append(navigation(next));
		return box;
	}

	function checkStep() {
		const box = panel(t('2. Check'));
		const c = wizard.checked;
		row(box, 'Controller', c.controller, {mono: true});
		row(box, 'Connection', t(c.transportLabel));
		row(box, 'Controller fingerprint', c.fingerprint, {mono: true});
		row(box, 'Join key', c.keyInInvitation ? t('In the invitation') : t('Typed in the next step'));
		box.append(helpNote(t('The invitation names the controller certificate. This firewall compares it when it connects. Nothing was changed yet.')));
		box.append(navigation(button(t('Back'), () => goto('paste')), button(t('Next'), () => goto(keySkipped() ? 'review' : 'key'), '')));
		return box;
	}

	function keyField(box) {
		const input = el('input');
		input.type = 'password';
		input.name = 'join_key';
		input.autocomplete = 'off';
		input.spellcheck = false;
		input.placeholder = 'FLT-XXXX-XXXX-XXXX-XXXX-XXXX';
		input.value = wizard.key;
		labeled(box, t('Join key'), input);
		return input;
	}

	function keyStep() {
		const box = panel(t('3. Join key'));
		const error = errorOutput();
		const input = keyField(box);
		box.append(helpNote(t('The administrator gives you the join key separately from the link, so the link alone cannot add a firewall.')), error);
		const next = action('Next: review', async () => {
			wizard.key = input.value.trim();
			if (wizard.key === '' ? !wizard.checked?.keyInInvitation : !validFormat(wizard.key, 'fleetJoinKeyOrEmpty')) {
				throw new Error(wizard.key === '' ? t('Enter the join key.') : t('The join key is not valid. Check it for typing mistakes.'));
			}
			goto('review');
		}, {kind: '', error});
		const back = button(t('Back'), () => { wizard.key = input.value.trim(); goto('check'); });
		box.append(navigation(...(values.state === 'seed ready' ? [next] : [back, next])));
		return box;
	}

	function managedConsent(box) {
		const input = el('input');
		input.type = 'checkbox';
		input.name = 'managed';
		labeled(box, t('Accept managed enrollment'), input);
		box.append(helpNote(t('A managed controller can change system DNS settings. Account management and configuration backup each require separate local permission.')));
		return input;
	}

	function reviewStep() {
		const box = panel(t('4. Review'));
		const seed = values.state === 'seed ready';
		row(box, 'Controller', seed ? values.controller : wizard.checked.controller, {mono: true});
		row(box, 'Connection', t(TRANSPORTS[seed ? values.transport : wizard.checked.transport] ?? ''));
		row(box, 'Join key', seed && values.mode === 'unattended' ? t('From the Factory seed') : wizard.key === '' ? t('From the invitation') : t('As typed'));
		const consent = managedConsent(box);
		if (seed && values.role) row(box, 'Invited role', t(values.role));
		row(box, 'Name and group', t('Set by the controller when it approves this firewall.'));
		box.append(
			helpNote(
			t(
			'This firewall asks the controller to join, shows a 6-digit number to compare, and receives the reviewed role after approval. Nothing changes until you select Join.')));
		const error = errorOutput();
		box.append(error);
		const join = action('Join', async () => {
			const body = consent.checked ? {managed: true} : {};
			if (!seed) body.invitation = wizard.invitation;
			if (wizard.key !== '') body.join_key = wizard.key;
			values = await call('join', body);
			wizard.invitation = '';
			wizard.key = '';
			wizard.checked = null;
			wizard.step = 'approve';
			draw();
		}, {kind: '', busy: 'Joining...', error});
		const previous = seed ? (values.mode === 'unattended' ? null : 'key') : keySkipped() ? 'check' : 'key';
		box.append(navigation(...(previous ? [button(t('Back'), () => goto(previous)), join] : [join])));
		return box;
	}

	function approveStep() {
		const box = panel(t('5. Approve'));
		const completing = values.state === 'completing';
		const code = el('output', values.code ?? '');
		code.dataset.fleetCode = '';
		labeled(box, t('Comparison number'), code);
		box.append(helpNote(t(completing ? HELP.completing : 'Ask the controller administrator to approve this firewall when the controller shows the same number.')));
		const error = errorOutput();
		box.append(error);
		const check = action('Check approval', async () => {
			const result = await call('resume');
			if (result.settle) {
				await call('resume');
				wizard.done = true;
				notify(t('This firewall joined the fleet.'));
			}
			await refresh();
		}, {kind: '', busy: 'Checking...', error});
		const cancel = completing
			? action('Discard request', async () => { await call('discard'); await refresh(); }, {confirmation: 'Discard the local request without telling the controller?', error})
			: action('Cancel request', async () => { await call('cancel'); await refresh(); }, {confirmation: 'Cancel this join request?', error});
		box.append(navigation(cancel, check));
		return box;
	}

	function doneStep() {
		const box = panel(t('6. Done'));
		box.append(el('p', t('This firewall joined the fleet. Confirm its Fleet firewall permit and apply the transport to allow status polling.')));
		return box;
	}

	function manual() {
		const box = panel(t('Join with a link and a key'));
		const link = el('input');
		link.name = 'manual_link';
		link.autocomplete = 'off';
		link.spellcheck = false;
		link.placeholder = 'https://fleet.example.net:8443/fleet/join#...';
		labeled(box, t('Join link'), link);
		const key = keyField(box);
		const consent = managedConsent(box);
		const error = errorOutput();
		box.append(helpNote(t('The link says how this firewall connects. On the console the same is available as freesense-fleet request.')), error);
		const join = action('Join', async () => {
			if (!fleetInvitation(link.value.trim())) throw new Error(t('This is not a Fleet invitation. Paste the link and key the controller showed.'));
			if (!validFormat(key.value.trim(), 'fleetJoinKeyOrEmpty') || key.value.trim() === '') throw new Error(t('The join key is not valid. Check it for typing mistakes.'));
			values = await call('join', {invitation: link.value.trim(), join_key: key.value.trim(), ...(consent.checked ? {managed:true} : {})});
			draw();
		}, {kind: '', busy: 'Joining...', error});
		box.append(navigation(join));
		return box;
	}

	const steps = {paste: pasteStep, check: checkStep, key: keyStep, review: reviewStep, approve: approveStep, done: doneStep};

	function join() {
		const section = el('section');
		section.dataset.fleetJoin = '';
		const waiting = values.state === 'awaiting approval' || values.state === 'completing';
		const current = startStep();
		wizard.step = current;
		if (!waiting && values.state !== 'seed ready') {
			const modes = actions();
			for (const [view, label] of [['guided', 'Guided'], ['manual', 'Manual']]) {
				const toggle = button(t(label), () => { wizard.view = view; draw(); }, wizard.view === view ? '' : 'secondary');
				toggle.setAttribute('aria-pressed', String(wizard.view === view));
				modes.append(toggle);
			}
			section.append(modes);
		}
		if (wizard.view === 'manual' && !waiting && values.state !== 'seed ready') { section.append(manual()); return section; }
		section.append(stepper(current), (steps[current] ?? pasteStep)());
		return section;
	}

	function leave() {
		const box = panel(t('Leave the fleet'));
		box.append(el('p', t('The controller loses access to this firewall. Its configuration stays as it is.')));
		const error = errorOutput();
		box.append(error, navigation(action('Leave the fleet', async () => { await call('leave'); wizard.done = false; await refresh(); },
			{kind: 'danger', confirmation: 'Leave the fleet? The controller loses access to this firewall.', error})));
		return box;
	}

	function draw() {
		clearTimeout(expiryTimer);
		const remaining=values.changePause?.remaining;
		if (Number.isInteger(remaining) && remaining>0 && remaining<=86400) {
			expiryTimer=setTimeout(()=>{if (!signal.aborted) refresh().catch(()=>{if (!signal.aborted) notify(t('Could not verify whether the suspension expired. Refresh the firewall status.'),{kind:'error'});});},Math.max(250,received+remaining*1000-Date.now()+250));
		}
		const nodes = [membership()];
		if (values.state === 'enrolled') {
			if (wizard.done) nodes.push(doneStep());
			if (allowed('transport')) {
				const transport = panel(t('Fleet WireGuard')), error = errorOutput();
				transport.append(helpNote(t('Confirm the Fleet callback permit in the System firewall, then apply the transport.')), error,
					navigation(action('Apply Fleet transport', async () => { await call('transport'); await refresh(); }, {error})));
				nodes.push(transport);
			}
			if (values.origin) {
				const origin = panel(t('Cloudflare Access TCP')), error = errorOutput();
				row(origin, 'Local callback listener', t(values.origin));
				origin.append(helpNote(t('Point the local Cloudflare connector at 127.0.0.1:18444.')), error);
				const controls = [];
				if (values.origin !== 'Listening' && allowed('originEnable')) controls.push(action('Enable local listener', async () => {
					await call('originEnable'); await refresh();
				}, {error}));
				if (values.role === 'managed' && !values.originManaged && allowed('originEnableManaged')) controls.push(action('Allow managed operations through the local listener', async () => {
					await call('originEnableManaged'); await refresh();
				}, {confirmation:'Allow the controller to use locally approved managed operations through the Cloudflare connector?', error}));
				if (values.origin !== 'Disabled' && allowed('originDisable')) controls.push(action('Disable local listener', async () => {
					await call('originDisable'); await refresh();
				}, {error}));
				if (controls.length) origin.append(navigation(...controls));
				nodes.push(origin);
			}
			if (values.networkRevision) {
				const network = panel(t('Direct TLS or Tailscale listener')), current = values.network;
				row(network, 'Status', t(current ? (current.listening ? 'Listening' : 'Pending') : 'Disabled'));
				if (current) row(network, 'Approved connection', t('{peer} to {address}', {peer:current.peer,address:current.address + ':8444'}));
				if (allowed('networkConfigure')) {
					const command = 'package.fleet.networkConfigure';
					network.append(helpNote(t('Choose the static LAN IPv4 or the local tailscale0 IPv4 and the one controller allowed to connect. Confirm the new System firewall policy after saving.')));
					settingsForm(network, {operation:command, descriptor:operations[command], api, signal, title:t('Network listener'),
						values:{revision:values.networkRevision,method:current?.method ?? 'direct',address:current?.address ?? '',peer:current?.peer ?? '',managed:current?.managed ?? false},
						submit:t('Save network listener'), saved:refresh});
				}
				if (current && allowed('networkDisable')) {
					const error = errorOutput();
					network.append(error,navigation(action('Disable network listener', async () => { await call('networkDisable',{revision:values.networkRevision}); await refresh(); }, {error})));
				}
				nodes.push(network);
			}
			if (values.changePause) {
				const state=values.changePause, box=panel(t('Emergency suspension'));
				row(box,'Controller changes',t(state.active ? 'Suspended' : 'Allowed'));
				if (state.fault) box.append(helpNote(t('The local suspension record needs review. A full administrator can reset it by resuming changes.')));
				if (state.until) row(box,'Suspended until',formatDateTime(state.until));
				if (state.by) row(box,'Suspended by',state.by);
				if (state.reason) row(box,'Local reason',state.reason);
				box.append(helpNote(t('Suspend controller changes for 1 to 24 hours. Monitoring, previews and previously authorized backup reads continue.')));
				const key=state.active ? 'resumeFleetChanges' : 'suspendFleetChanges';
				if (operations[key]) settingsForm(box,{operation:key,descriptor:operations[key],api,signal,
					title:t(state.active?'Resume controller changes':'Suspend controller changes'),submit:t(state.active?'Resume changes':'Suspend changes'),
					values:{revision:state.revision,...(state.active?{}:{hours:1,reason:''})},saved:refresh});
				nodes.push(box);
			}
			if (typeof values.userAccess === 'boolean') {
				const users = panel(t('Fleet account access'));
				row(users, 'Status', t(values.userAccess ? 'Enabled' : 'Disabled'));
				users.append(helpNote(t('The controller can create accounts with the fleet-user- prefix and update accounts it owns. Use freesense-fleet users-release NAME locally to keep an account under local control.')));
				if (operations.saveFleetUserConsent) {
					settingsForm(users, {operation:'saveFleetUserConsent', descriptor:{...operations.saveFleetUserConsent,
						confirmation:t('Change Fleet permission to manage non-administrator accounts?')}, api, signal,
						title:t('Account permission'), submit:t('Save account permission'), values:{revision:values.userConsentRevision,enabled:values.userAccess},saved:refresh});
				}
				nodes.push(users);
			}
			if (typeof values.backupExport === 'boolean') {
				const backup = panel(t('Configuration backup export'));
				row(backup, 'Status', t(values.backupExport ? 'Enabled' : 'Disabled'));
				backup.append(helpNote(t('A full administrator can change this permission in Diagnostics > Backup & Restore.')));
				nodes.push(backup);
			}
			if (typeof values.replicaCopies === 'boolean') {
				const copies = panel(t('Controller copies')), error = errorOutput();
				row(copies, 'Status', t(values.replicaCopies ? 'Allowed' : 'Not allowed'));
				copies.append(helpNote(t('The controller can store encrypted copies of its own backups here, so it can be rebuilt if it is lost. The copies are opaque to this firewall.')));
				const key = values.replicaCopies ? 'replicasDisable' : 'replicasEnable';
				if (allowed(key)) copies.append(error, navigation(action(values.replicaCopies ? 'Stop controller copies' : 'Allow controller copies', async () => {
					await call(key, {}); await refresh();
				}, {confirmation: values.replicaCopies ? '' : 'Allow the controller to store encrypted copies of its own backups on this firewall?', error})));
				if (values.replicaCopies && detail.archive) {
					const feedback = errorOutput(), download = button(t('Download recovery archive'), async () => {
						download.disabled = true;
						try { await api.download(detail.archive, detail.archive.filename, signal); }
						catch (failure) { if (!signal.aborted) feedback.textContent = failure.message; }
						finally { download.disabled = false; }
					});
					copies.append(helpNote(t('Use the archive and the recovery key to rebuild a lost controller on Fleet > Recovery.')), feedback, navigation(download));
				}
				nodes.push(copies);
			}
			if (values.dnsOwner) {
				const dns = panel(t('Managed DNS')), error = errorOutput();
				row(dns, 'Template', values.dnsOwner);
				if (values.dnsConflict) dns.append(helpNote(t('Local DNS settings differ from the last applied template.')));
				if (allowed('dnsRelease')) dns.append(error, navigation(action('Release DNS template ownership', async () => {
					await call('dnsRelease', {revision: values.dnsRevision}); await refresh();
				}, {confirmation:'Release this DNS template and keep the current DNS settings?', error})));
				nodes.push(dns);
			}
			if (allowed('leave')) nodes.push(leave());
		} else if (values.state !== 'needs attention' && allowed('join')) nodes.push(join());
		target.replaceChildren(...nodes);
	}

	draw();
}
