/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {style, choices, el, errorOutput, labeled, iconChip} from '../shared/ui.js';
import {message} from '../shared/language.js';
import {icon} from './navigation.js';
import {registerForm,RequestError} from '../shared/commands.js';
import {icon as fontIcon} from '../shared/icons.js';

// Setting name to the data-* attribute on <html> that the stylesheets read.
export const appearanceAttributes = {mode:'mode',accent:'accent',density:'density',nav:'nav',topnav:'topnav',
	menu_icons:'menuIcons',page_width:'pageWidth'};

// Bootstrap's colour mode: data-bs-theme is always light or dark. `auto` follows the browser and tracks its changes.
const browserDark = matchMedia('(prefers-color-scheme: dark)');
export function applyColourMode(mode) {
	const root = document.documentElement;
	root.dataset.bsTheme = mode === 'light' || (mode === 'auto' && !browserDark.matches) ? 'light' : 'dark';
}
browserDark.addEventListener('change', () => {
	if (document.documentElement.dataset.mode === 'auto') applyColourMode('auto');
});

// The look of the signed-in account is kept for this tab, so a reload paints it before the session is read again
// (early-appearance.js). Signing out forgets it. Nothing here is a credential.
export const rememberedAppearance = 'freesense.appearance';
export function rememberAppearance(settings) {
	const root = document.documentElement.dataset;
	try {
		if (settings === null) { sessionStorage.removeItem(rememberedAppearance); return; }
		// Only a password session survives a reload; an API key leaves nothing behind in the tab.
		if (sessionStorage.getItem('freesense.session-kind') !== 'password') return;
		sessionStorage.setItem(rememberedAppearance,JSON.stringify(Object.fromEntries(Object.values(appearanceAttributes).map(attribute => [attribute,root[attribute] ?? '']))));
	} catch {
		// Storage can be unavailable; the look then loads with the session.
	}
}

const help = {
	mode: 'Automatic follows the light or dark setting of your browser or system.',
	accent: 'The colour of buttons, links and the active menu entry.',
	start_page: 'The page that opens after you sign in, unless you were sent to another page.',
	density: 'Compact tightens tables, cards and the dashboard.',
	nav: 'Both layouts use the same menus. On a small screen they use one collapsed menu.',
	topnav: 'Choose whether the top menu stays visible while you scroll on a larger screen.',
	menu_icons: 'Automatic adapts the labels to the available space. Small screens always show menu names.',
	page_width: 'Default keeps the content at 1680 px. Classic is narrower; Wide and Full window width use more of the screen.',
	language: 'Use the system language or select a language for your account.',
	hostname_menu: 'Replaces the Help menu title with the system hostname or FQDN.',
};

// Name card above the tabs: avatar initial, user name and where the account lives.
function accountHeader(profile) {
	const card = el('header');
	card.className = 'account-card';
	card.dataset.accountCard = '';
	const avatar = el('span',(profile.initials || profile.username || '?').slice(0,2).toUpperCase());
	avatar.className = 'account-avatar account-card-avatar';
	avatar.setAttribute('aria-hidden','true');
	const text = el('div');
	const name = el('strong',profile.name || profile.username);
	const facts = [profile.hostname ? '@' + profile.hostname : '', profile.fqdn && profile.fqdn !== profile.hostname ? profile.fqdn : '',
		(profile.groups ?? []).join(', ')].filter(Boolean);
	const line = el('small',[profile.name ? profile.username : '',...facts].filter(Boolean).join(' · '));
	text.append(name,line);
	card.append(avatar,text);
	return card;
}

function accountTabs(security) {
	const tabs = el('nav');
	style(tabs, 'tabs'), tabs.dataset.tabs = '';
	tabs.setAttribute('aria-label',message('Account settings'));
	const pages = [['/account/profile','Profile'],['/account/appearance','Appearance'],['/account/preferences','Preferences']];
	if (security) pages.push(['/account/security','Security']);
	for (const [path,title] of pages) {
		const link = el('a',message(title));
		link.href = path;
		link.dataset.page = '';
		if (path === location.pathname) link.setAttribute('aria-current','page');
		tabs.append(link);
	}
	return tabs;
}

export async function accountPage(content, api, signal, permissions, saved, revoked) {
	const security = Boolean(permissions.ownApiKeys || permissions.ownPassword || permissions.twoFactor);
	const tabs = accountTabs(security);
	const identity = api.request('/api/v1/me/profile',{signal});
	if (location.pathname === '/account/security') {
		if (!security) throw new RequestError(403);
		content.append(accountHeader(await identity),tabs);
		const {securityPage} = await import('./account-security.js');
		if (!signal.aborted) await securityPage(content,api,signal,revoked,permissions);
		return;
	}
	const profile = location.pathname === '/account/profile';
	const preferences = location.pathname === '/account/preferences';
	const operation = profile ? 'saveAccountProfile' : 'saveAccountAppearance';
	const tab = profile ? 'Profile' : preferences ? 'Preferences' : 'Appearance';
	const [values, registry, who] = await Promise.all([
		profile ? identity : api.request('/api/v1/me/preferences',{signal}), api.request('/api/v1/forms',{signal}), identity,
	]);
	if (signal.aborted) return;
	const descriptor = registry.operations[operation];
	const form = el('form');
	form.className = 'account-form';
	const heading = el('h2',message(preferences ? 'When you sign in' : tab));
	heading.prepend(iconChip(icon(profile ? 'account' : preferences ? 'preferences' : 'appearance')));
	form.append(heading);
	const fields = new Map();
	if (profile) {
		const username = el('p');
		username.dataset.field = ''; style(username, 'field');
		username.append(el('b',message('User name')),el('span',values.username));
		form.append(username);
		if (!values.local) {
			const note = el('p');
			note.dataset.field = ''; style(note, 'field');
			note.append(el('b',message('Profile')),el('span',message('Managed on the authentication server.')));
			form.append(note);
		} else {
			for (const [name,label,detail] of [
				['name','Display name','Your avatar uses the initials of this name. Up to 64 characters.'],
				['email','Email','Optional contact address for this account.'],
			]) {
				const input = el('input');
				input.name = name;
				input.value = values[name];
				input.disabled = !descriptor;
				input.type = 'text';
				input.autocomplete = name === 'email' ? 'email' : 'name';
				if (name === 'email') input.inputMode = 'email';
				labeled(form,message(label),input);
				const hint = el('small',message(detail));
				hint.id = 'profile-help-' + name;
				const error = errorOutput(name);
				error.id = 'profile-error-' + name;
				input.setAttribute('aria-label',message(label));
				input.setAttribute('aria-describedby',hint.id + ' ' + error.id);
				input.parentElement.append(hint,error);
				fields.set(name,input);
			}
		}
	}
	for (const [name,field] of Object.entries(values.fields ?? {})) {
		if (['start_page','live','browser_title','interface_order','log_filters'].includes(name) !== preferences) continue;
		const labels = Object.fromEntries(Object.entries(values.choiceLabels[name]).map(([key,label])=>[key,message(label)]));
		const control = choices(field,values[name],labels);
		control.name = name;
		control.disabled = !descriptor;
		labeled(form,message(field.label),control);
		if (help[name]) {
			const detail = el('small',message(help[name]));
			detail.id = 'appearance-help-' + name;
			control.setAttribute('aria-label',message(field.label));
			control.setAttribute('aria-describedby',detail.id);
			control.parentElement.append(detail);
		}
		fields.set(name,control);
		if (name === 'accent') control.dataset.swatches = '';
	}
	const menu = fields.get('nav');
	const topFields = ['topnav','menu_icons'];
	function updateTopFields() {
		for (const name of topFields) {
			const control = fields.get(name);
			control.parentElement.hidden = menu.value !== 'top';
			control.disabled = !descriptor || menu.value !== 'top';
		}
	}
	if (menu) {
		updateTopFields();
		menu.addEventListener('change',updateTopFields,{signal});
	}
	content.append(accountHeader(who),tabs,form);
	// Appearance changes show at once; Save keeps them, Cancel or leaving the page puts back the saved look.
	let committed = {};
	const preview = () => {
		const root = document.documentElement.dataset;
		for (const [name,attribute] of Object.entries(appearanceAttributes)) {
			const control = fields.get(name);
			if (control && !control.disabled) root[attribute] = control.value;
		}
		applyColourMode(root.mode);
	};
	const revert = () => {
		const root = document.documentElement.dataset;
		for (const [attribute,value] of Object.entries(committed)) {
			if (value === undefined) delete root[attribute]; else root[attribute] = value;
		}
		applyColourMode(root.mode);
	};
	if (!profile && !preferences) {
		committed = Object.fromEntries(Object.values(appearanceAttributes).map(attribute => [attribute,document.documentElement.dataset[attribute]]));
		form.addEventListener('change',preview,{signal});
		signal.addEventListener('abort',revert,{once:true});
	}
	if (descriptor && (!profile || values.local)) {
		const actions = el('footer');
		const button = el('button');
		button.append(fontIcon('save'),document.createTextNode(message('Save')));
		button.dataset.save = '';
		button.type = 'submit';
		button.disabled = true;
		actions.append(button);
		if (!profile && !preferences) {
			const cancel = el('button',message('Cancel'));
			cancel.type = 'button';
			style(cancel,'button.secondary');
			cancel.dataset.action = 'cancel-appearance';
			cancel.addEventListener('click',() => {
				for (const [name,control] of fields) if (Object.hasOwn(values,name)) control.value = values[name];
				revert();
				if (menu) updateTopFields();
				form.dispatchEvent(new Event('input',{bubbles:true}));
			});
			actions.append(cancel);
		}
		actions.append(errorOutput());
		form.append(actions);
		let revision = values.revision;
		registerForm(form,{descriptor,signal,computed:{revision:()=>revision},async execute(body) {
			const result = await api.request(descriptor.path,{method:descriptor.method, command:operation, body, signal});
			if (signal.aborted) return;
			revision = result.revision;
			for (const [name,control] of fields) control.value = result[name];
			Object.assign(values,result);
			if (!profile && !preferences) {
				committed = Object.fromEntries(Object.values(appearanceAttributes).map(attribute => [attribute,document.documentElement.dataset[attribute]]));
				rememberAppearance(result);
			}
			if (menu) updateTopFields();
			await saved(tab,result);
			requestAnimationFrame(() => {
				if (!signal.aborted && document.activeElement === document.body) button.focus({preventScroll:true});
			});
		}});
	}
	if (preferences && permissions.dashboard && registry.operations.resetDashboardLayout) {
		const {accountDashboardReset} = await import('./dashboard.js');
		if (!signal.aborted) await accountDashboardReset(content,api,signal,registry.operations.resetDashboardLayout);
	}
}
