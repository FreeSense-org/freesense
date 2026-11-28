/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// The notice centre behind the bell: a count badge that is polled, and a dropdown card that lists the notices.
// Notice text is plain text from the appliance; it is only ever written with textContent, never parsed as HTML.
import {message} from '../shared/language.js';
import {icon} from '../shared/icons.js';

const CSS = '/assets/shell/notices.css';
const PATHS = {count: '/api/v1/notices/count', list: '/api/v1/notices', read: '/api/v1/notices/read', dismiss: '/api/v1/notices/dismiss', clear: '/api/v1/notices/clear'};
const SETTINGS = '/system/advanced/notifications';
const SEVERITY = {info: 'info', warning: 'warning', error: 'error', critical: 'error'};
const RANK = {info: 0, warning: 1, error: 2, critical: 3};
const LABEL = {info: 'Info', warning: 'Warning', error: 'Error', critical: 'Critical'};
const SOURCES = {gateway: 'Gateways', config: 'Configuration', certificates: 'Certificates', notifications: 'Notifications', system: 'System'};
const POLL_MS = 30000;
const POLL_HIDDEN_MS = 60000;
const POLL_OPEN_MS = 10000;
const LOCAL_PATH = /^\/(?!\/)[A-Za-z0-9_./?=&%-]*$/;

function element(tag, className, text) {
	const node = document.createElement(tag);
	if (className) node.className = className;
	if (text !== undefined) node.textContent = text;
	return node;
}

function button(label, className, handler) {
	const node = element('button', className, label);
	node.type = 'button';
	node.addEventListener('click', handler);
	return node;
}

export class NoticeCenter {
	#api;
	#button;
	#panel;
	#badge;
	#live;
	#timer = 0;
	#generation = 0;
	#active = false;
	#editor = false;
	#settings = false;
	#items = [];
	#counts = {unread: 0, total: 0, highest: null};
	#announced = 0;
	#loaded = false;
	#signature = '';

	constructor({api, button: bell, panel}) {
		this.#api = api;
		this.#button = bell;
		this.#panel = panel;
		this.#badge = bell.querySelector('.bell-badge');
		this.#live = document.getElementById('notice-live');
		if (!document.querySelector(`link[href="${CSS}"]`)) {
			const link = element('link');
			link.rel = 'stylesheet';
			link.href = CSS;
			document.head.append(link);
		}
		bell.addEventListener('click', () => this.#toggle());
		panel.addEventListener('keydown', event => this.#key(event));
		document.addEventListener('click', event => {
			if (this.#open && !panel.contains(event.target) && !bell.contains(event.target)) this.#close(false);
		});
		document.addEventListener('keydown', event => {
			if (event.key === 'Escape' && this.#open && !panel.contains(document.activeElement)) this.#close(true);
		});
		document.addEventListener('visibilitychange', () => { if (this.#active && !document.hidden) this.#poll(); });
		panel.addEventListener('click', event => { if (event.target.closest('a[data-page]')) this.#close(false); });
	}

	get #open() { return !this.#panel.hidden; }

	/** Show the bell for a signed-in operator who may see notices, and start polling. */
	start(permissions) {
		this.stop();
		if (!permissions?.notices) return;
		this.#active = true;
		this.#editor = permissions.noticesEditor === true;
		this.#settings = permissions.advancedNotifications === true;
		this.#announced = 0;
		this.#loaded = false;
		this.#signature = '';
		this.#button.hidden = false;
		this.#label();
		this.#poll();
	}

	/** Sign-out: hide the bell, stop polling and forget every notice. */
	stop() {
		this.#active = false;
		this.#generation++;
		clearTimeout(this.#timer);
		this.#close(false);
		this.#button.hidden = true;
		this.#items = [];
		this.#counts = {unread: 0, total: 0, highest: null};
		this.#panel.replaceChildren();
		this.#loaded = false;
		this.#signature = '';
		this.#badge.hidden = true;
		this.#badge.textContent = '';
		this.#live.textContent = '';
	}

	/** Refresh the translated names after a language change. */
	language() {
		if (!this.#active) return;
		this.#label();
		if (this.#open) this.#render();
	}

	#label() {
		const unread = this.#counts.unread;
		const name = message('Notifications');
		const text = unread > 0 ? name + ': ' + message('{n} unread notifications', {n: unread}) : (this.#counts.total === 0 ? message('No notifications') : name);
		this.#button.setAttribute('aria-label', text);
		this.#button.title = text;
		this.#panel.setAttribute('aria-label', name);
	}

	#schedule() {
		clearTimeout(this.#timer);
		if (!this.#active) return;
		const delay = this.#open ? POLL_OPEN_MS : (document.hidden ? POLL_HIDDEN_MS : POLL_MS);
		this.#timer = setTimeout(() => this.#poll(), delay);
	}

	async #poll() {
		clearTimeout(this.#timer);
		if (!this.#active) return;
		const generation = this.#generation;
		try {
			if (this.#open) await this.#load(generation);
			else this.#apply(await this.#api.request(PATHS.count), generation);
		} catch {
			// A failed poll keeps the last known state; the next one retries. A 401 is handled by the shell's sign-out.
			if (this.#open && generation === this.#generation) this.#failure();
		}
		if (generation === this.#generation) this.#schedule();
	}

	async #load(generation = this.#generation) {
		const data = await this.#api.request(PATHS.list);
		if (generation !== this.#generation || !Array.isArray(data?.items)) return;
		this.#items = data.items;
		this.#loaded = true;
		this.#apply({unread: data.unread, total: data.total, highest: this.#highest(data.items)}, generation);
		this.#render();
	}

	#highest(items) {
		let best = null;
		for (const item of items) if (!item.read && (best === null || RANK[item.severity] > RANK[best])) best = item.severity;
		return best;
	}

	#apply(counts, generation = this.#generation) {
		if (generation !== this.#generation || !Number.isInteger(counts?.unread) || !Number.isInteger(counts?.total)) return;
		const rising = counts.unread > this.#announced;
		this.#counts = {unread: counts.unread, total: counts.total, highest: counts.highest in RANK ? counts.highest : null};
		this.#announced = counts.unread;
		const badge = this.#badge;
		badge.hidden = counts.unread === 0;
		badge.textContent = counts.unread > 99 ? '99+' : String(counts.unread);
		badge.dataset.severity = SEVERITY[this.#counts.highest] ?? 'info';
		this.#button.classList.toggle('is-clear', counts.total === 0);
		this.#label();
		if (rising) this.#live.textContent = message('{n} unread notifications', {n: counts.unread});
	}

	async #toggle() {
		if (this.#open) { this.#close(true); return; }
		this.#panel.hidden = false;
		this.#button.setAttribute('aria-expanded', 'true');
		this.#render();
		this.#panel.focus({preventScroll: true});
		await this.#poll();
	}

	#close(restoreFocus) {
		if (this.#panel.hidden) return;
		this.#panel.hidden = true;
		this.#button.setAttribute('aria-expanded', 'false');
		if (restoreFocus) this.#button.focus();
		this.#schedule();
	}

	#focusable() {
		return [...this.#panel.querySelectorAll('a[href], button:not([disabled]), summary')].filter(node => !node.closest('[hidden]') && node.getClientRects().length > 0);
	}

	#key(event) {
		if (event.key === 'Escape') {
			event.preventDefault();
			this.#close(true);
			return;
		}
		const items = this.#focusable();
		if (event.key === 'Tab' && items.length > 0) {
			const first = items[0], last = items.at(-1), here = document.activeElement;
			if (event.shiftKey && (here === first || here === this.#panel)) { event.preventDefault(); last.focus(); }
			else if (!event.shiftKey && here === last) { event.preventDefault(); first.focus(); }
		} else if ((event.key === 'ArrowDown' || event.key === 'ArrowUp') && items.length > 0 && !(event.target instanceof HTMLInputElement)) {
			event.preventDefault();
			const index = items.indexOf(document.activeElement);
			const next = event.key === 'ArrowDown' ? (index + 1) % items.length : (index <= 0 ? items.length - 1 : index - 1);
			items[next].focus();
		}
	}

	async #command(command, path, body) {
		try {
			await this.#api.request(path, {method: 'PUT', command, body});
		} catch (error) {
			// An id that is already gone (404) is the state the operator wanted; anything else shows below.
			if (error?.status !== 404) { this.#failure(); return; }
		}
		await this.#load();
	}

	#failure() {
		const note = this.#panel.querySelector('.notice-error');
		if (note) note.hidden = false;
	}

	#render() {
		const panel = this.#panel;
		// Rebuild only when something shows differently, so a refresh never closes an opened detail or moves the focus.
		const signature = JSON.stringify([this.#loaded, this.#editor, this.#settings, document.documentElement.lang, Math.floor(Date.now() / 60000), this.#items]);
		if (signature === this.#signature && panel.childElementCount > 0) {
			const note = panel.querySelector('.notice-error');
			if (note) note.hidden = true;
			return;
		}
		this.#signature = signature;
		const focused = panel.contains(document.activeElement) ? document.activeElement.dataset?.focus : undefined;
		const inside = panel.contains(document.activeElement);
		const heading = element('div', 'notice-head');
		heading.append(element('h2', '', message('Notifications')));
		if (this.#editor && this.#items.length > 0) {
			const mark = button(message('Mark all as read'), 'notice-link', () => this.#command('markNoticesRead', PATHS.read, {}));
			mark.dataset.action = 'mark-all';
			mark.dataset.focus = 'mark-all';
			mark.disabled = this.#counts.unread === 0;
			heading.append(mark);
		}
		const problem = element('p', 'notice-error', message('The notices could not be loaded.'));
		problem.setAttribute('role', 'alert');
		problem.hidden = true;
		const children = [heading, problem];
		if (!this.#loaded) {
			const loading = element('p', 'notice-loading', message('Loading…'));
			loading.setAttribute('role', 'status');
			children.push(loading);
		} else if (this.#items.length === 0) {
			const empty = element('div', 'notice-empty');
			const mark = element('span', 'notice-ok');
			mark.append(icon('check'));
			empty.append(mark, element('p', '', message('No notifications. Everything is quiet.')));
			children.push(empty);
		} else {
			const list = element('ul', 'notice-list');
			for (const item of this.#items) list.append(this.#row(item));
			children.push(list);
		}
		const foot = element('div', 'notice-foot');
		if (this.#settings) {
			const link = element('a', 'notice-link', message('Notification settings'));
			link.href = SETTINGS;
			link.dataset.page = '';
			link.dataset.focus = 'settings';
			foot.append(link);
		}
		if (this.#editor && this.#items.length > 0) {
			const clear = button(message('Dismiss all'), 'notice-link', () => this.#command('clearNotices', PATHS.clear, {}));
			clear.dataset.action = 'dismiss-all';
			clear.dataset.focus = 'dismiss-all';
			foot.append(clear);
		}
		if (foot.childElementCount > 0) children.push(foot);
		panel.replaceChildren(...children);
		if (inside) (focused !== undefined ? [...panel.querySelectorAll('[data-focus]')].find(
			node => node.dataset.focus === focused) : null)?.focus() ?? panel.focus({preventScroll: true});
	}

	#row(item) {
		const severity = SEVERITY[item.severity] ?? 'info';
		const row = element('li', 'notice-item');
		row.dataset.severity = severity;
		row.dataset.id = item.id;
		row.classList.toggle('is-unread', item.read !== true);
		const mark = element('span', 'notice-icon');
		mark.append(icon(severity));
		const body = element('div', 'notice-body');
		const title = element('p', 'notice-title');
		title.append(element('span', 'visually-hidden', message(LABEL[item.severity] ?? 'Info') + ': '));
		if (typeof item.url === 'string' && LOCAL_PATH.test(item.url)) {
			const link = element('a', '', item.subject);
			link.href = item.url;
			link.dataset.page = '';
			link.dataset.focus = 'link:' + item.id;
			if (this.#editor && !item.read) link.addEventListener('click', () => {
				void this.#api.request(PATHS.read, {method: 'PUT', command: 'markNoticesRead', body: {id: item.id}}).catch(() => {}); });
			title.append(link);
		} else title.append(document.createTextNode(item.subject));
		if (item.count > 1) title.append(element('span', 'notice-count', ' ×' + item.count));
		const meta = element('p', 'notice-meta');
		const category = element('span', '', message(SOURCES[item.source] ?? item.source));
		const time = element('time', '', this.#age(item.updated ?? item.created));
		const stamp = new Date((item.updated ?? item.created) * 1000);
		time.dateTime = stamp.toISOString();
		time.title = stamp.toLocaleString(document.documentElement.lang);
		meta.append(category, document.createTextNode(' · '), time);
		body.append(title, meta);
		if (item.body) {
			const details = element('details', 'notice-details');
			details.append(element('summary', '', message('Details')), element('pre', '', item.body));
			body.append(details);
		}
		row.append(mark, body);
		if (this.#editor) {
			const dismiss = button('', 'notice-dismiss', () => this.#command('dismissNotice', PATHS.dismiss, {id: item.id}));
			dismiss.append(icon('close'));
			dismiss.dataset.focus = 'dismiss:' + item.id;
			dismiss.setAttribute('aria-label', message('Dismiss') + ': ' + item.subject);
			dismiss.title = message('Dismiss');
			row.append(dismiss);
		}
		return row;
	}

	#age(seconds) {
		const delta = Math.round(seconds - Date.now() / 1000);
		const format = new Intl.RelativeTimeFormat(document.documentElement.lang, {numeric: 'auto'});
		const abs = Math.abs(delta);
		if (abs < 60) return format.format(0, 'second');
		if (abs < 3600) return format.format(Math.round(delta / 60), 'minute');
		if (abs < 86400) return format.format(Math.round(delta / 3600), 'hour');
		return format.format(Math.round(delta / 86400), 'day');
	}
}
