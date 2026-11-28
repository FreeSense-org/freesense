/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {registerForm} from '../shared/commands.js';
import {message as translated} from '../shared/language.js';

// The browser session key lives in sessionStorage only: it ends with the tab, never reaches localStorage or a cookie.
const STORE = 'freesense.session';
const KIND = 'freesense.session-kind';
const EXPIRED = 'Your session has expired. Sign in again.';

// The same limits as the server's login descriptor (SignInRoutes::descriptors).
export const LOGIN = {encoding: 'json', fields: {
	username: {type: 'string', required: true, label: 'User name', minBytes: 1, maxBytes: 64},
	password: {type: 'string', required: true, label: 'Password', minBytes: 1, maxBytes: 1024, sensitive: true}}};

/**
 * The password half of the sign-in page. `open(token, fromPassword)` establishes the session for a key; it is the
 * same path an API key takes. The password form and its mode toggle are shown only on the local sign-in page.
 */
export function passwordSignIn({api, credentials, keyInput, open}) {
	const $ = selector => document.querySelector(selector);
	const form = $('#password-sign-in'), toggle = $('#sign-in-mode'), user = $('#sign-in-user'), pass = $('#sign-in-password');
	const notice = $('#sign-in-notice');
	const available = credentials.hasAttribute('data-local-sign-in') && form !== null;
	// The local page offers an API key only when Admin Access allows it. Without a password form the key is the only way in.
	const keyAllowed = !available || credentials.hasAttribute('data-key-sign-in');
	let mode = available ? 'password' : 'key';

	function setMode(next, focus = true) {
		mode = available ? (keyAllowed ? next : 'password') : 'key';
		form.hidden = mode !== 'password';
		credentials.hidden = mode === 'password';
		toggle.textContent = translated(mode === 'password' ? 'Use an API key' : 'Use a password');
		if (focus) (mode === 'password' ? (user.value ? pass : user) : keyInput).focus();
	}

	if (available) {
		toggle.hidden = !keyAllowed;
		if (keyAllowed) toggle.addEventListener('click', () => setMode(mode === 'password' ? 'key' : 'password'));
		registerForm(form, {descriptor: LOGIN, async execute({username, password}) {
			pass.value = '';
			notice.hidden = true;
			try {
				const session = await api.request('/api/v1/auth/login', {method: 'POST', command: 'login', body: {username, password}});
				if (typeof session?.token !== 'string') throw new Error('Invalid appliance session.');
				await open(session.token, true);
			} catch (error) {
				pass.focus();
				throw error;
			}
		}});
		setMode('password');
	}

	const forget = () => { sessionStorage.removeItem(STORE); sessionStorage.removeItem(KIND); };
	const restore = () => {
		// Only a token that a password sign-in stored here comes back; any other value is not a session of this page.
		const token = sessionStorage.getItem(KIND) === 'password' ? sessionStorage.getItem(STORE) : null;
		if (!available || !token || document.documentElement.dataset.signedIn !== undefined) return;
		open(token, true).catch(error => { forget(); show(translated(EXPIRED), false); });
	};
	if (available) addEventListener('pageshow', event => { if (event.persisted) restore(); });

	/** The page returns to sign-in. Returns true when the password form took the focus. */
	function show(message = '', keep = false) {
		const session = sessionStorage.getItem(STORE) !== null;
		if (!keep) forget();
		if (!available) return false;
		if (session && message && !keep) message = translated(EXPIRED);
		setMode(mode, false);
		notice.textContent = message;
		notice.hidden = !message || mode !== 'password';
		if (mode === 'password') (user.value ? pass : user).focus();
		return mode === 'password';
	}

	return {
		show, forget, restore,
		remember: token => { sessionStorage.setItem(STORE, token); sessionStorage.setItem(KIND, 'password'); },
		/** End the server session of the key that is in use. Call before the key is cleared. */
		logout() {
			if (!sessionStorage.getItem(STORE)) return;
			forget();
			api.request('/api/v1/auth/logout', {method: 'POST', command: 'logout', body: {}}).catch(() => {});
		}
	};
}
