/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '../shared/language.js';
import {modal, popupMenu} from '../shared/ui.js';

const icons = {
	search: 'M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0zm-2 5 6 6',
	signout: 'M10 4H4v16h6m4-13 5 5-5 5m-6-5h11',
	dashboard: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
	system: 'M4 5h16v6H4zM4 13h16v6H4zM7 8h1m-1 8h1m4-8h5m-5 8h5',
	interfaces: 'M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v5m-6 3v-3h12v3',
	firewall: 'm12 3 8 3v5c0 4-3 8-8 10-5-2-8-6-8-10V6zM9 12l2 2 4-5',
	services: 'M6 4h12a2 2 0 0 1 2 2v3H4V6a2 2 0 0 1 2-2zm-2 9h16v5a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2zm3-6h1m-1 9h1m4 0h5',
	vpn: 'M6 10h12v11H6zM8 10V7a4 4 0 0 1 8 0v3m-4 4v3',
	status: 'M4 4v16h16M7 15l4-5 4 2 5-7',
	diagnostics: 'M4 4v4a5 5 0 0 0 10 0V4M4 4h3m4 0h3m-5 9v3a4 4 0 0 0 8 0v-4m-2-2a2 2 0 1 0 4 0 2 2 0 0 0-4 0',
	help: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zm-3-13a3 3 0 1 1 5 2c-1 1-2 1-2 3m0 3h.01',
	refresh: 'M20 11a8 8 0 0 0-14-4L4 9m0-5v5h5M4 13a8 8 0 0 0 14 4l2-2m0 5v-5h-5',
	more: 'M5 12h.01M12 12h.01M19 12h.01',
	bell: 'M6 9a6 6 0 0 1 12 0c0 6 2 7 2 8H4c0-1 2-2 2-8zm4 11h4',
	plus: 'M12 5v14M5 12h14',
	edit: 'M4 20h4L19 9l-4-4L4 16zM13 7l4 4',
	trash: 'M4 7h16M9 7V4h6v3m-8 0 1 13h8l1-13M10 11v6m4-6v6',
	copy: 'M9 9h11v11H9zM5 15V4h11',
	key: 'M14 10a5 5 0 1 1-4 5l-6 0v-3h3v-3h3',
	appearance: 'M12 3a9 9 0 1 0 0 18 3 3 0 0 0 0-6 3 3 0 0 1 0-6 3 3 0 0 0 0-6zM7 11h.01M9 7h.01M14 7h.01',
	preferences: 'M4 7h10m4 0h2M4 17h2m4 0h10M14 4v6M8 14v6',
	account: 'M16 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0zM4 21v-2a5 5 0 0 1 5-5h6a5 5 0 0 1 5 5v2',
};
const narrow = matchMedia('(max-width: 50rem)');
const helpTopics = {
	system:'base-os/system-administration/', interfaces:'base-os/interfaces-and-networking/', firewall:'base-os/firewall-and-nat/',
	services:'base-os/built-in-services/', status:'operations/monitoring-and-logs/', diagnostics:'operations/diagnostics-and-troubleshooting/',
};

// The groups left open in the side layout survive a reload of the page within the session.
const OPEN_KEY = 'fs-open-groups';
function savedOpen() {
	try { return new Set(JSON.parse(sessionStorage.getItem(OPEN_KEY) ?? '[]')); } catch { return new Set(); }
}
function saveOpen(open) {
	try { sessionStorage.setItem(OPEN_KEY,JSON.stringify([...open])); } catch { /* storage may be blocked */ }
}

function helpTopic(link,path) {
	if (!link) return 'reference/menu-guide/';
	if (link.hasAttribute('data-home')) return '';
	if (link.dataset.menuItem === 'system-routing') return 'base-os/routing-and-high-availability/';
	if (link.hasAttribute('data-package-service')) return 'packages/catalog/';
	if (link.pathname === '/packages') return path === '/packages' ? 'packages/installing-packages/' : 'packages/catalog/';
	return helpTopics[link.dataset.menuGroup] ?? 'reference/menu-guide/';
}

// Every icon is decorative: the control that holds it must carry its own accessible name (text or aria-label).
export function icon(name) {
	const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
	svg.setAttribute('viewBox','0 0 24 24');
	svg.setAttribute('aria-hidden','true');
	svg.setAttribute('class','shell-icon');
	const path = document.createElementNS(svg.namespaceURI, 'path');
	path.setAttribute('d',icons[name]);
	svg.append(path);
	return svg;
}

// Menu icons come from the navigation payload as Font Awesome names such as fa-gear (assets/third-party/fontawesome).
export function menuIcon(name) {
	const glyph = document.createElement('i');
	glyph.className = 'fa-solid ' + (/^fa-[a-z0-9-]{1,40}$/.test(name) ? name : 'fa-circle') + ' shell-fa';
	glyph.setAttribute('aria-hidden','true');
	return glyph;
}

export function labelHome(anchor, title) {
	if (!anchor) return;
	const label = document.createElement('span');
	label.textContent = message(title);
	anchor.title = message(title);
	anchor.replaceChildren(menuIcon('fa-table-cells-large'),label);
}

// The command palette is the shared modal (Bootstrap Dialog on the <dialog> in shell.html): Esc, a backdrop click and the Esc button
// close it, Tab stays inside, and the focus goes back to what opened it.
class MenuSearch {
	#dialog = document.getElementById('menu-search');
	#modal = modal({dialog: this.#dialog, keep: true, dismissible: true, onClose: () => this.#clear()});
	#trigger = document.getElementById('open-menu-search');
	#input = this.#dialog.querySelector('input');
	#list = this.#dialog.querySelector('[role="listbox"]');
	#empty = this.#dialog.querySelector('[role="status"]');
	#entries;
	#beforeOpen;
	#shown = [];
	#selected = 0;

	constructor(entries, beforeOpen = () => {}) {
		this.#entries = entries;
		this.#beforeOpen = beforeOpen;
		const shortcut = /Mac|iPad|iPhone/.test(navigator.platform) ? '⌘ K' : 'Ctrl K';
		this.#trigger.querySelector('kbd').textContent = shortcut;
		this.language();
		this.#trigger.prepend(icon('search'));
		this.#input.before(icon('search'));
		this.#trigger.addEventListener('click', () => this.#open());
		document.addEventListener('keydown', event => {
			if (this.#trigger.hidden || event.isComposing || event.altKey || !(event.ctrlKey || event.metaKey) ||
				event.key.toLowerCase() !== 'k') return;
			event.preventDefault();
			this.#open();
		});
		this.#dialog.querySelector('button').addEventListener('click', () => this.#modal.close());
		this.#input.addEventListener('input', () => this.#render());
		this.#input.addEventListener('keydown', event => {
			if (event.isComposing) return;
			if (event.key === 'Enter') {
				event.preventDefault();
				this.#go(this.#selected);
			} else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
				event.preventDefault();
				const count = this.#shown.length;
				if (count) this.#mark((this.#selected + (event.key === 'ArrowDown' ? 1 : -1) + count) % count);
			}
		});
		this.#list.addEventListener('click', event => {
			const option = event.target.closest('[role="option"]');
			if (option) this.#go(Number(option.dataset.index));
		});
	}

	enable() {
		this.#trigger.hidden = false;
	}

	reset() {
		this.#trigger.hidden = true;
		this.#modal.close();
		this.#clear();
	}

	language() {
		this.#trigger.title = message('Search menus ({shortcut})',{shortcut:this.#trigger.querySelector('kbd').textContent});
	}

	#open() {
		if (this.#trigger.hidden) return;
		if (!this.#dialog.open) {
			this.#beforeOpen();
			this.#input.value = '';
			this.#modal.open();
			this.#render();
		}
		this.#input.focus();
	}

	#clear() {
		this.#input.value = '';
		this.#shown = [];
		this.#list.replaceChildren();
		this.#input.removeAttribute('aria-activedescendant');
		this.#empty.hidden = true;
	}

	#render() {
		const words = this.#input.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
		const query = words.join(' ');
		const ranked = [[], [], []];
		for (const entry of this.#entries()) {
			const label = entry.label.toLowerCase();
			const text = label + ' ' + entry.group.toLowerCase() + ' ' + entry.sub.toLowerCase();
			if (!words.every(word => text.includes(word))) continue;
			const rank = label.startsWith(query) ? 0 : label.includes(query) ? 1 : 2;
			ranked[rank].push(entry);
		}
		this.#shown = ranked.flat().slice(0, 50);
		this.#list.replaceChildren(...this.#shown.map(({label,group,sub,inactive}, index) => {
			const option = document.createElement('li');
			option.id = 'menu-search-option-' + index;
			option.dataset.index = index;
			option.setAttribute('role','option');
			option.setAttribute('aria-selected','false');
			if (inactive) option.setAttribute('aria-disabled','true');
			const path = document.createElement('small');
			path.textContent = sub ? group + ' / ' + sub : group;
			option.append(label, path);
			return option;
		}));
		this.#empty.hidden = this.#shown.length > 0;
		this.#mark(0);
	}

	#mark(index) {
		this.#list.children[this.#selected]?.setAttribute('aria-selected','false');
		this.#selected = index;
		const option = this.#list.children[index];
		if (option) {
			option.setAttribute('aria-selected','true');
			this.#input.setAttribute('aria-activedescendant',option.id);
			option.scrollIntoView({block:'nearest'});
		} else {
			this.#input.removeAttribute('aria-activedescendant');
		}
	}

	#go(index) {
		const selected = this.#shown[index];
		if (!selected || selected.inactive) return;
		const current = this.#entries().find(entry => entry.link === selected.link && entry.path === selected.path);
		if (!current) {
			this.#render();
			return;
		}
		this.#modal.close();
		current.link.click();
	}
}

export class ShellNavigation {
	#sections = new Map();
	#nav;
	#mobile;
	#root;
	#active;
	#search;
	#account = document.getElementById('account-menu');
	#toggle = document.getElementById('account-toggle');
	// The account menu is the shared popupMenu (Bootstrap Menu) as a disclosure: its link and buttons keep their roles, arrow keys,
	// Home and End move between them, Esc closes it onto the toggle, a click outside or on an entry closes it.
	#accountMenu = popupMenu(this.#toggle, document.getElementById('account-panel'), {role: 'none', placement: 'bottom-end'});
	#badge = null;
	#host;
	#signout = document.getElementById('sign-out');
	#local = false;
	#hostMode = '';
	#hostIdentity = null;
	#foot = document.getElementById('rail-foot');

	constructor(nav, mobile, view, root = document.documentElement) {
		this.#nav = nav;
		this.#mobile = mobile;
		this.#root = root;
		this.#search = new MenuSearch(() => {
			if (nav.hidden) return [];
			const items = [];
			const account = document.getElementById('account-appearance-link');
			for (const link of [...nav.querySelectorAll('a[data-page],a[data-unported]'), account]) {
				if (!link || link.closest('[hidden]')) continue;
				const inactive = link.hasAttribute('data-unported');
				if (!inactive && (link.origin !== location.origin || link.search || link.hash || !view(link.pathname))) continue;
				const group = link.closest('.shell-group')?.querySelector('summary').textContent.trim() ?? '';
				let heading = link.previousElementSibling;
				while (heading && !heading.matches('small[data-subgroup-label]')) heading = heading.previousElementSibling;
				items.push({link, label:link.textContent.trim(), group, sub:heading?.textContent.trim() ?? '', path:inactive ? '' : link.pathname, inactive});
			}
			return items;
		}, () => {
			// Opening the palette from the account menu closes that menu first; the palette then returns the focus to its toggle.
			if (this.#accountMenu.isOpen) {
				this.#accountMenu.hide();
				this.#toggle.focus();
			}
		});
		const launch = document.getElementById('account-search');
		const mastSearch = document.getElementById('open-menu-search');
		launch.querySelector('kbd').textContent = mastSearch.querySelector('kbd').textContent;
		launch.prepend(icon('search'));
		this.#signout.prepend(icon('signout'));
		launch.addEventListener('click', () => {
			this.#accountMenu.hide();
			this.#toggle.focus();
			mastSearch.click();
		});
		const collapse = document.getElementById('rail-collapse');
		const setRail = collapsed => {
			if (collapsed) root.dataset.rail = 'collapsed';
			else delete root.dataset.rail;
			collapse.setAttribute('aria-pressed',String(collapsed));
			try { localStorage.setItem('fs-rail',collapsed ? 'collapsed' : 'open'); } catch { /* storage may be blocked */ }
		};
		try { if (localStorage.getItem('fs-rail') === 'collapsed') setRail(true); } catch { /* storage may be blocked */ }
		collapse.addEventListener('click',() => setRail(root.dataset.rail !== 'collapsed'));
		// In the icon rail a group icon first widens the rail, then opens its group.
		nav.addEventListener('click',event => {
			const entry = event.target.closest('.shell-submenu a:not([aria-disabled]),.shell-submenu button');
			if (entry && root.dataset.nav !== 'side' && !narrow.matches) this.#closeExcept();
			if (entry?.dataset.action === 'logout') this.#signout.click();
			if (root.dataset.rail === 'collapsed' && root.dataset.nav === 'side' && !narrow.matches && event.target.closest('summary')) setRail(false);
		},true);
		this.#mobile.addEventListener('click',() => this.#setMobile(mobile.getAttribute('aria-expanded') !== 'true'));
		document.addEventListener('keydown',event => {
			if (event.key !== 'Escape' || event.target.closest('dialog[open]')) return;
			const section = document.activeElement?.closest('.shell-group[open]');
			if (section) {
				section.open = false;
				section.querySelector('summary').focus();
			} else if (mobile.getAttribute('aria-expanded') === 'true') {
				this.#setMobile(false);
				mobile.focus();
			}
		});
		document.addEventListener('click',event => {
			if (!narrow.matches && root.dataset.nav !== 'side' && !nav.contains(event.target)) this.#closeExcept();
		});
		narrow.addEventListener('change',() => this.#setMobile(false));
	}

	account(account, host) {
		this.#badge = account;
		this.#host = host;
		this.#account.hidden = !account;
		if (!account) return;
		this.#account.querySelector('.account-avatar').textContent = account.initials.toUpperCase() || '·';
		this.#account.querySelector('.account-caption b').textContent = account.username;
		this.#account.querySelector('.account-caption small').textContent = '@' + host;
		this.#account.querySelector('.account-identity').textContent = message('Signed in as {account}',{account:account.username + '@' + host});
		this.#signout.classList.add('menu-item');
		this.#account.querySelector('.account-panel').append(this.#signout);
	}

	language() {
		this.#search.language();
		for (const element of this.#nav.querySelectorAll('[data-msg]')) {
			if (element.hasAttribute('data-home')) continue;
			const text = message(element.dataset.msg);
			element.querySelector(':scope > span').textContent = text;
			if (element.matches('summary')) element.title = text;
			if (element.hasAttribute('data-hint')) element.title = message(element.dataset.hint);
		}
		for (const {label,input,none} of this.#sections.values()) {
			const text = message('Filter {group}…',{group:message(label)});
			input.placeholder = text;
			input.setAttribute('aria-label',text);
			none.textContent = message('No matching entries.');
		}
		this.hostname(this.#hostMode,this.#hostIdentity);
		this.account(this.#badge,this.#host);
	}

	/** Breadcrumb for the page header: section, the menu entry when it differs from the page, then the page. */
	trail(title) {
		const link = this.#nav.querySelector('[aria-current="page"]');
		const parts = [];
		const section = link?.closest('.shell-group')?.querySelector('summary');
		if (section) parts.push(section.textContent.trim());
		const entry = link?.textContent.trim();
		if (entry && entry !== title && !link.hasAttribute('data-home')) parts.push(entry);
		parts.push(title);
		return parts.join(' / ');
	}

	hostname(mode,identity) {
		this.#hostMode = mode;
		this.#hostIdentity = identity;
		document.getElementById('rail-host-name').textContent = identity?.host && !identity.fallback ? identity.host : message('FreeSense firewall');
		const summary = this.#sections.get('help')?.section.querySelector('summary');
		if (!summary) return;
		let caption = message(summary.dataset.msg);
		if (identity?.host && !identity.fallback) {
			if (mode === 'fqdn') caption = identity.host;
			else if (mode === 'hostonly') caption = identity.host.split('.')[0];
		}
		summary.title = caption;
		summary.querySelector('span').textContent = caption;
	}

	/**
	 * Build the menu from the session's `navigation` payload: sections > groups > items. The Dashboard section is the single
	 * home link. A ported entry the identity may not open is hidden; an unported entry is shown greyed (aria-disabled, no href,
	 * no navigation). Call `sync()` afterwards.
	 */
	render(navigation) {
		this.#clear();
		for (const section of navigation) {
			if (section.id === 'dashboard') {
				const item = section.groups[0]?.items[0];
				if (!item) continue;
				const home = this.#anchor(section,item);
				home.dataset.home = '';
				labelHome(home,section.label);
				this.#nav.append(home);
				continue;
			}
			const details = document.createElement('details');
			details.className = 'shell-group';
			const summary = document.createElement('summary');
			summary.className = 'shell-group-label';
			summary.dataset.msg = section.label;
			summary.append(menuIcon(section.icon),document.createElement('span'));
			const links = document.createElement('div');
			links.className = 'shell-submenu';
			// The wide panel of the top layout: group title and filter box above the captioned sections. The side layout and the
			// small-screen menu hide the header and show the same sections as an indented list.
			const head = document.createElement('div');
			head.className = 'shell-panel-head';
			const title = document.createElement('strong');
			title.dataset.msg = section.label;
			title.append(document.createElement('span'));
			const input = document.createElement('input');
			input.type = 'search';
			input.autocomplete = 'off';
			input.spellcheck = false;
			input.maxLength = 64;
			head.append(menuIcon(section.icon),title,input);
			const body = document.createElement('div');
			body.className = 'shell-panel-body';
			const none = document.createElement('p');
			none.className = 'shell-panel-empty';
			none.setAttribute('role','status');
			none.hidden = true;
			links.append(head,body,none);
			details.append(summary,links);
			let previous = null;
			for (const group of section.groups) {
				if (!group.items.length) continue;
				const block = document.createElement('div');
				block.className = 'shell-section';
				if (group.id === 'session') block.dataset.session = '';
				if (group.label) {
					const heading = document.createElement('small');
					heading.dataset.subgroupLabel = '';
					heading.dataset.msg = group.label;
					heading.append(menuIcon(group.icon),document.createElement('span'));
					block.append(heading);
				} else if (previous !== null && !previous.label) {
					const divider = document.createElement('span');
					divider.className = 'shell-divider';
					divider.setAttribute('role','separator');
					block.append(divider);
				}
				previous = group;
				for (const item of group.items) block.append(this.#anchor(section,item));
				body.append(block);
			}
			this.#nav.append(details);
			const entry = {section:details,links,input,none,label:section.label};
			this.#sections.set(section.id,entry);
			input.addEventListener('input',() => this.#filter(entry));
			links.addEventListener('keydown',event => this.#panelKeys(event,entry));
			details.addEventListener('toggle',() => {
				if (narrow.matches) return;
				if (this.#root.dataset.nav === 'side') {
					const open = savedOpen();
					if (details.open) open.add(section.id);
					else open.delete(section.id);
					saveOpen(open);
					return;
				}
				if (details.open) {
					this.#closeExcept(details);
					if (document.activeElement === summary) input.focus();
				} else if (input.value) {
					input.value = '';
					this.#filter(entry);
				}
			});
		}
		this.language();
		this.#restore();
	}

	/** Several groups may stay open in the side layout: the ones the account left open this session, plus the current one. */
	#restore() {
		if (this.#root.dataset.nav !== 'side' || narrow.matches) return;
		const open = savedOpen();
		for (const [id,{section}] of this.#sections) if (open.has(id)) section.open = true;
	}

	/** Live filter of the wide panel: every word must occur in the entry or in the caption of its section. */
	#filter({links,input,none}) {
		const words = input.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
		let visible = 0;
		for (const block of links.querySelectorAll('.shell-section')) {
			const caption = block.querySelector('[data-subgroup-label]')?.textContent.toLowerCase() ?? '';
			let shown = 0;
			for (const entry of block.querySelectorAll('a,button')) {
				const match = words.every(word => (entry.textContent.toLowerCase() + ' ' + caption).includes(word));
				entry.toggleAttribute('data-filtered',!match);
				if (match && !entry.hidden) shown++;
			}
			block.toggleAttribute('data-empty',shown === 0);
			visible += shown;
		}
		none.hidden = words.length === 0 || visible > 0;
	}

	/** Arrow keys move between the filter box and the visible entries; Enter in the box opens the first match. */
	#panelKeys(event,{links,input}) {
		if (event.isComposing || narrow.matches || this.#root.dataset.nav === 'side') return;
		const entries = [...links.querySelectorAll('a:not([hidden]):not([data-filtered]):not([aria-disabled]),button:not([hidden]):not([data-filtered])')];
		if (event.key === 'Enter' && event.target === input) {
			event.preventDefault();
			entries[0]?.click();
			return;
		}
		if (!['ArrowDown','ArrowUp','Home','End'].includes(event.key)) return;
		event.preventDefault();
		const ring = [input,...entries];
		const index = ring.indexOf(document.activeElement);
		let next = 0;
		if (event.key === 'End') next = ring.length - 1;
		else if (event.key === 'ArrowDown') next = (index + 1) % ring.length;
		else if (event.key === 'ArrowUp') next = (index + ring.length - 1) % ring.length;
		ring[next]?.focus();
	}

	/** The rendered anchor of a menu item id such as system-routing, or null when it is not in the menu. */
	link(itemId) {
		return this.#nav.querySelector('[data-menu-item="' + CSS.escape(itemId) + '"]');
	}

	#anchor(section,item) {
		if (item.action) {
			// A shell action such as Logout: a button that looks like the entries of its group.
			const button = document.createElement('button');
			button.type = 'button';
			button.id = 'menu-' + item.id;
			button.dataset.menuGroup = section.id;
			button.dataset.menuItem = item.id;
			button.dataset.msg = item.label;
			button.dataset.action = item.action;
			button.append(menuIcon(item.icon),document.createElement('span'));
			return button;
		}
		const anchor = document.createElement('a');
		anchor.id = item.id === 'help-about' ? 'context-help' : 'menu-' + item.id;
		anchor.dataset.menuGroup = section.id;
		anchor.dataset.menuItem = item.id;
		anchor.dataset.msg = item.label;
		if (item.id.startsWith('package-')) anchor.dataset.packageService = '';
		anchor.append(menuIcon(item.icon),document.createElement('span'));
		if (item.external) {
			anchor.href = item.path;
			anchor.target = '_blank';
			anchor.rel = 'noopener noreferrer';
			anchor.hidden = true;
		} else if (!item.ported) {
			anchor.className = 'is-unported';
			anchor.setAttribute('role','link');
			anchor.setAttribute('aria-disabled','true');
			anchor.tabIndex = -1;
			anchor.dataset.unported = '';
			anchor.dataset.hint = item.hint ?? 'Not ported yet';
		} else {
			anchor.href = item.path ?? '/';
			anchor.dataset.page = '';
			anchor.hidden = item.allowed?.read !== true;
			if (item.related?.length) anchor.dataset.related = item.related.join(' ');
		}
		return anchor;
	}

	#clear() {
		this.#nav.replaceChildren();
		this.#sections.clear();
	}

	sync(localAccount) {
		this.#local = localAccount;
		for (const anchor of this.#nav.querySelectorAll('a[data-menu-group="help"]')) anchor.hidden = !localAccount;
		for (const {section,links} of this.#sections.values()) {
			section.hidden = !links.querySelector('a:not([hidden])');
		}
		this.#search.enable();
		this.#foot.hidden = false;
	}

	reset() {
		this.#search.reset();
		this.#foot.hidden = true;
		this.#clear();
		this.#local = false;
		this.#hostMode = '';
		this.#hostIdentity = null;
		this.#accountMenu.hide();
		this.account(null);
		this.#signout.classList.remove('menu-item');
		this.#account.after(this.#signout);
		for (const field of this.#account.querySelectorAll('.account-avatar,.account-caption b,.account-caption small,.account-identity')) field.textContent = '';
		this.#setMobile(false);
		this.#active = undefined;
		try { sessionStorage.removeItem(OPEN_KEY); } catch { /* storage may be blocked */ }
	}

	current(path) {
		let best;
		let bestLength = -1;
		const home = ['/','/overview','/dashboard'].includes(path);
		for (const link of this.#nav.querySelectorAll('a[data-page]:not([hidden])')) {
			const candidates = [new URL(link.href).pathname, ...(link.dataset.related?.split(' ') ?? [])];
			if (link.hasAttribute('data-home') && home) candidates.push(path);
			for (const url of candidates) {
				if ((url === path || (url !== '/' && path.startsWith(url + '/'))) && url.length > bestLength) {
					best = link;
					bestLength = url.length;
				}
			}
		}
		for (const link of this.#nav.querySelectorAll('[aria-current]')) link.removeAttribute('aria-current');
		best?.setAttribute('aria-current','page');
		const contextHelp = document.getElementById('context-help');
		const docs = 'https://docs.freesense.org/2.0/' + helpTopic(best,path);
		if (contextHelp) contextHelp.href = docs;
		document.getElementById('page-help').href = docs;
		const section = best?.closest('.shell-group');
		for (const {section: group} of this.#sections.values()) group.toggleAttribute('data-current', group === section);
		if (path === this.#active) return;
		this.#active = path;
		this.#setMobile(false);
		const rail = this.#root.dataset.nav === 'side' && !narrow.matches;
		if (!rail) this.#closeExcept();
		if (section && rail) section.open = true;
	}

	layout() {
		this.#setMobile(false);
		const side = this.#root.dataset.nav === 'side';
		const current = side ? this.#nav.querySelector('[data-current]') : undefined;
		if (side && !narrow.matches) {
			// The side layout keeps every group the account left open, and the group of the current page.
			const open = savedOpen();
			for (const [id,{section}] of this.#sections) section.open = open.has(id) || section === current;
			return;
		}
		const focused = document.activeElement?.closest('.shell-group');
		this.#closeExcept(focused ?? current);
	}

	#setMobile(open) {
		this.#mobile.setAttribute('aria-expanded',String(open));
		this.#nav.toggleAttribute('data-mobile-open',open);
	}

	#closeExcept(section) {
		for (const {section: other} of this.#sections.values()) if (other !== section) other.open = false;
	}
}
