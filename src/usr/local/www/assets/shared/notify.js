/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Toast service. One stack, bottom-right (top on narrow screens). Success and info close by themselves after ~4 s, warnings and
// errors stay until dismissed; hovering or focusing a toast pauses its timer. The `#feedback` region stays the screen-reader
// announcement, so toasts carry no live role of their own. Own markup, theme tokens only (CSP: no inline style).
import {message} from './language.js';

const limit = 3;
const lifetime = 4000;
const icons = {success: 'fa-circle-check', info: 'fa-circle-info', warning: 'fa-triangle-exclamation', error: 'fa-circle-exclamation'};
let stack = null;

function host() {
	if (stack?.isConnected) return stack;
	stack = document.createElement('div');
	stack.className = 'fs-toasts';
	stack.dataset.toasts = '';
	document.body.append(stack);
	return stack;
}

function dismiss(toast) {
	if (toast.dataset.closing) return;
	toast.dataset.closing = '1';
	clearTimeout(toast.timer);
	const remove = () => toast.remove();
	toast.addEventListener('transitionend', remove, {once: true});
	setTimeout(remove, 300);
}

export function notify(text, {kind = 'success', action = null} = {}) {
	if (!text) return null;
	const root = host();
	const shown = message(text);
	const same = [...root.children].find(item => item.dataset.text === shown && item.dataset.kind === kind);
	if (same) {
		same.remove();
	}
	while (root.children.length >= limit) root.firstElementChild.remove();
	const toast = document.createElement('div');
	toast.className = 'fs-toast';
	toast.dataset.kind = kind;
	toast.dataset.text = shown;
	const icon = document.createElement('i');
	icon.className = 'fa-solid ' + (icons[kind] ?? icons.info);
	icon.setAttribute('aria-hidden', 'true');
	const body = document.createElement('span');
	body.className = 'fs-toast-text';
	body.dataset.text = shown; // painted by CSS so the text exists once in the DOM (the #feedback live region)
	const close = document.createElement('button');
	close.type = 'button';
	close.className = 'fs-toast-close';
	close.setAttribute('aria-label', message('Dismiss'));
	const mark = document.createElement('i');
	mark.className = 'fa-solid fa-xmark';
	mark.setAttribute('aria-hidden', 'true');
	close.append(mark);
	close.addEventListener('click', () => dismiss(toast));
	toast.append(icon, body);
	if (action) {
		const run = document.createElement('button');
		run.type = 'button';
		run.className = 'fs-toast-action';
		run.textContent = message(action.label);
		run.addEventListener('click', () => { dismiss(toast); action.run(); });
		toast.append(run);
	}
	toast.append(close);
	const arm = () => {
		if (kind === 'success' || kind === 'info') toast.timer = setTimeout(() => dismiss(toast), lifetime);
	};
	toast.addEventListener('pointerenter', () => clearTimeout(toast.timer));
	toast.addEventListener('pointerleave', arm);
	toast.addEventListener('focusin', () => clearTimeout(toast.timer));
	toast.addEventListener('focusout', arm);
	root.append(toast);
	requestAnimationFrame(() => toast.setAttribute('data-shown', ''));
	arm();
	return toast;
}
